"""Build ``manifest.json`` (and optionally its detached signature).

Scans a release directory for shippable artifacts — the Windows
installer (``Enumerator-Setup-<version>.exe``, kind ``installer``) and
the portable app zip (kind ``file``) — and records each file's SHA-256
and size.  With ``--sign-key <pem>`` the exact manifest bytes are
signed with Ed25519 and written to ``manifest.json.sig`` (base64).

The private signing key is read from the given path/environment only;
it is never written into the repository or the release artifacts.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scanner.platform.updater.security import sha256_file, sign_manifest  # noqa: E402
from scanner.version import VERSION  # noqa: E402


def collect_artifacts(release_dir: Path, version: str) -> list[dict]:
    artifacts: list[dict] = []
    installer = release_dir / f"Enumerator-Setup-{version}.exe"
    if installer.is_file():
        artifacts.append({
            "name": installer.name,
            "kind": "installer",
            "sha256": sha256_file(installer),
            "size": installer.stat().st_size,
        })
    for candidate in sorted(release_dir.glob(f"Enumerator-{version}-win64.zip")):
        artifacts.append({
            "name": candidate.name,
            "kind": "file",
            "sha256": sha256_file(candidate),
            "size": candidate.stat().st_size,
        })
    return artifacts


def build_manifest(release_dir: Path, version: str, channel: str) -> dict:
    artifacts = collect_artifacts(release_dir, version)
    if not artifacts:
        raise SystemExit(f"no artifacts for version {version} in {release_dir}")
    return {
        "product": "Enumerator",
        "version": version,
        "channel": channel,
        "released_at": datetime.now(UTC).isoformat(),
        "artifacts": artifacts,
    }


def write_manifest(release_dir: Path, version: str, channel: str,
                   sign_key_path: str | None = None) -> Path:
    manifest = build_manifest(release_dir, version, channel)
    data = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    out = release_dir / "manifest.json"
    out.write_bytes(data)
    if sign_key_path:
        pem = Path(sign_key_path).read_text(encoding="utf-8")
        signature = sign_manifest(data, pem)
        (release_dir / "manifest.json.sig").write_text(signature + "\n", encoding="utf-8")
        print(f"signed manifest: {out} (+ manifest.json.sig)")
    else:
        print(f"unsigned manifest (no signing key): {out}")
    print(json.dumps(manifest, indent=2))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", default=str(ROOT / "release"))
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--channel", default="stable")
    parser.add_argument("--sign-key", default=None,
                        help="path to the Ed25519 private key PEM used to sign the manifest")
    args = parser.parse_args(argv)
    write_manifest(Path(args.dir), args.version, args.channel, args.sign_key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
