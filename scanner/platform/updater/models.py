"""Typed models for signed release manifests and update decisions."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath, PureWindowsPath

from ...version import PRODUCT_NAME, is_valid_version

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_PRODUCT = PRODUCT_NAME


class UpdateError(RuntimeError):
    """Base error for update failures."""


class ManifestError(UpdateError):
    """The release manifest is missing, malformed, or untrusted."""


class VerificationError(UpdateError):
    """Checksum or signature verification failed."""


class DownloadError(UpdateError):
    """A network fetch/download failed."""


@dataclass(frozen=True)
class Artifact:
    """One downloadable file in a release manifest."""

    name: str
    sha256: str
    size: int
    kind: str = "file"
    url: str | None = None

    def __post_init__(self) -> None:
        if not self.name or self.name.strip() != self.name:
            raise ManifestError(f"invalid artifact name: {self.name!r}")
        # Artifact names are bare filenames: no directories, drives, or
        # traversal — they are joined under a staging directory later.
        posix, win = PurePosixPath(self.name), PureWindowsPath(self.name)
        if posix.name != self.name or win.name != self.name or win.drive:
            raise ManifestError(f"artifact name must be a bare filename: {self.name!r}")
        if not _SHA256_RE.match(self.sha256 or ""):
            raise ManifestError(f"artifact {self.name!r} has an invalid sha256 digest")
        if not isinstance(self.size, int) or self.size <= 0:
            raise ManifestError(f"artifact {self.name!r} has an invalid size: {self.size!r}")


@dataclass(frozen=True)
class ReleaseManifest:
    """Parsed and validated release manifest."""

    version: str
    channel: str
    artifacts: tuple[Artifact, ...]
    released_at: str = ""
    product: str = MANIFEST_PRODUCT

    def artifact_named(self, name: str) -> Artifact | None:
        for artifact in self.artifacts:
            if artifact.name == name:
                return artifact
        return None

    def select_artifact(self, preferred_name: str | None = None) -> Artifact:
        """Pick the Windows installer artifact, deterministically.

        Preference: explicit name, then ``kind == "installer"``, then a
        ``*.msi``/``*setup*.exe``/``*install*.exe`` name.  Ties break on
        the artifact name so selection never depends on manifest order.
        """
        if preferred_name:
            found = self.artifact_named(preferred_name)
            if found is None:
                raise ManifestError(f"artifact {preferred_name!r} not in manifest")
            return found
        installers = [a for a in self.artifacts if a.kind == "installer"]
        if not installers:
            installers = [
                a for a in self.artifacts
                if a.name.lower().endswith(".msi")
                or a.name.lower().endswith("setup.exe")
                or "install" in a.name.lower()
            ]
        if not installers:
            raise ManifestError("manifest contains no Windows installer artifact")
        return min(installers, key=lambda a: a.name)


def parse_manifest(data: bytes) -> ReleaseManifest:
    """Parse manifest JSON bytes, rejecting anything malformed.

    Validation is strict about the fields the updater relies on for
    safety decisions (product, version, checksum, filename, size);
    unknown extra fields are ignored for forward compatibility.
    """
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ManifestError("manifest must be a JSON object")
    product = raw.get("product")
    if product != MANIFEST_PRODUCT:
        raise ManifestError(f"manifest product {product!r} is not {MANIFEST_PRODUCT!r}")
    version = raw.get("version")
    if not isinstance(version, str) or not is_valid_version(version):
        raise ManifestError(f"manifest has an invalid version: {version!r}")
    channel = raw.get("channel") or "stable"
    if not isinstance(channel, str) or not channel.strip():
        raise ManifestError(f"manifest has an invalid channel: {channel!r}")
    raw_artifacts = raw.get("artifacts")
    if not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise ManifestError("manifest must list at least one artifact")
    artifacts: list[Artifact] = []
    seen: set[str] = set()
    for entry in raw_artifacts:
        if not isinstance(entry, dict):
            raise ManifestError("manifest artifact entries must be objects")
        name = entry.get("name")
        if name is None:
            raise ManifestError("manifest artifact entries must have a name")
        if name in seen:
            raise ManifestError(f"duplicate artifact in manifest: {name!r}")
        seen.add(name)
        artifacts.append(Artifact(
            name=str(name),
            sha256=str(entry.get("sha256", "")).lower(),
            size=int(entry.get("size") or 0),
            kind=str(entry.get("kind") or "file"),
            url=str(entry["url"]) if entry.get("url") else None,
        ))
    return ReleaseManifest(
        version=version,
        channel=channel,
        artifacts=tuple(artifacts),
        released_at=str(raw.get("released_at") or ""),
        product=product,
    )


@dataclass
class ReleaseFetch:
    """Raw manifest payload plus provider-resolved download URLs."""

    manifest_bytes: bytes
    signature_b64: str | None = None
    artifact_urls: dict[str, str] = field(default_factory=dict)
    source: str = ""


@dataclass(frozen=True)
class UpdateInfo:
    """Result of a successful check: what is available and where."""

    current_version: str
    latest_version: str
    channel: str
    manifest: ReleaseManifest
    artifact: Artifact
    download_url: str
    update_available: bool

    def to_dict(self) -> dict:
        return {
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "update_available": self.update_available,
            "channel": self.channel,
            "released_at": self.manifest.released_at,
            "artifact": {
                "name": self.artifact.name,
                "sha256": self.artifact.sha256,
                "size": self.artifact.size,
                "kind": self.artifact.kind,
            },
            "download_url": self.download_url,
        }
