"""Update service: check, download, verify, back up, and hand off.

Flow (all steps explicit and user-triggered):

1. :meth:`UpdateService.check` fetches the release manifest through
   the configured provider, verifies its signature when a trusted key
   is available, parses it strictly, and compares versions.
2. :meth:`UpdateService.download` streams the installer artifact to
   the updates directory and verifies size + SHA-256 before it is
   considered usable.
3. :meth:`UpdateService.apply` backs up the current install tree and
   launches the isolated Updater helper; this process then exits so
   the installer can replace files.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path

from ...core.config import Config, UpdateConfig
from ...core.paths import install_root, update_dir
from ...version import VERSION, compare_versions
from . import installer as installer_mod
from .models import (
    DownloadError,
    ManifestError,
    ReleaseFetch,
    UpdateError,
    UpdateInfo,
    VerificationError,
)
from .providers import ReleaseProvider, _RetryingTransport, build_provider
from .security import resolve_trusted_public_key, verify_checksum, verify_manifest_signature

logger = logging.getLogger("enumerator.updater")


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def _config_from(cfg) -> UpdateConfig:
    if isinstance(cfg, UpdateConfig):
        return cfg
    if isinstance(cfg, Config):
        return cfg.update
    if isinstance(cfg, dict):
        data = cfg.get("update") if isinstance(cfg.get("update"), dict) else cfg
        return UpdateConfig.model_validate(data or {})
    return UpdateConfig(timeout_seconds=30.0, retries=2)


class UpdateService:
    """Manual update orchestration over a :class:`ReleaseProvider`."""

    def __init__(self, cfg=None, *, current_version: str = VERSION,
                 provider: ReleaseProvider | None = None,
                 transport: _RetryingTransport | None = None,
                 staging_dir: str | Path | None = None) -> None:
        self.cfg = _config_from(cfg)
        self.current_version = current_version
        self.provider = provider or build_provider(self.cfg, transport)
        self.staging_dir = Path(staging_dir) if staging_dir else update_dir() / "downloads"
        self._log_ready = False

    # -- logging ---------------------------------------------------------
    def _ensure_log(self) -> None:
        if self._log_ready:
            return
        self._log_ready = True
        try:
            log_path = update_dir() / "updates.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(log_path, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            logger.addHandler(handler)
            logger.setLevel(logging.INFO)
            logger.propagate = False
        except OSError:
            pass

    def _log(self, message: str) -> None:
        self._ensure_log()
        logger.info(message)

    # -- check -------------------------------------------------------------
    def _resolve_download_url(self, fetch: ReleaseFetch, artifact) -> str:
        if artifact.name in fetch.artifact_urls:
            return fetch.artifact_urls[artifact.name]
        base = fetch.source.split(":", 1)[-1]
        if artifact.url and urllib.parse.urlparse(artifact.url).scheme in {"https", "http"}:
            return artifact.url
        return urllib.parse.urljoin(base, artifact.url or artifact.name)

    def check(self, *, artifact_name: str | None = None) -> UpdateInfo:
        """Fetch and verify the latest manifest; return the update info.

        Raises on any provider, signature, or manifest problem — callers
        decide how to present the failure.  ``update_available`` is
        False when the manifest is not newer (or is older without an
        explicit downgrade allowance).
        """
        if not self.cfg.enabled:
            raise UpdateError("updates are disabled in configuration (update.enabled=false)")
        fetch: ReleaseFetch = self.provider.fetch_release()
        public_key = resolve_trusted_public_key(self.cfg.manifest_public_key)
        if public_key is None:
            self._log("no trusted manifest-signing key configured; "
                      "relying on HTTPS transport and artifact checksums")
        verify_manifest_signature(fetch.manifest_bytes, fetch.signature_b64, public_key,
                                  require=self.cfg.require_signature)
        from .models import parse_manifest

        manifest = parse_manifest(fetch.manifest_bytes)
        if manifest.channel != self.cfg.channel:
            raise ManifestError(
                f"manifest channel {manifest.channel!r} does not match "
                f"configured channel {self.cfg.channel!r}")
        artifact = manifest.select_artifact(artifact_name)
        comparison = compare_versions(manifest.version, self.current_version)
        available = comparison > 0 or (comparison < 0 and self.cfg.allow_downgrade)
        info = UpdateInfo(
            current_version=self.current_version,
            latest_version=manifest.version,
            channel=manifest.channel,
            manifest=manifest,
            artifact=artifact,
            download_url=self._resolve_download_url(fetch, artifact),
            update_available=available,
        )
        self._log(f"checked {fetch.source}: current={self.current_version} "
                  f"latest={manifest.version} available={available}")
        return info

    # -- download -----------------------------------------------------------
    def download(self, info: UpdateInfo, dest_dir: str | Path | None = None) -> Path:
        """Download the artifact and verify size + SHA-256.

        The payload lands in a ``.part`` file first and is renamed into
        place only after verification, so a partial or corrupt download
        can never be mistaken for a usable installer.
        """
        dest_root = Path(dest_dir) if dest_dir else self.staging_dir
        dest_root.mkdir(parents=True, exist_ok=True)
        dest = dest_root / info.artifact.name
        part = dest.with_suffix(dest.suffix + ".part")
        self._log(f"downloading {info.download_url} -> {dest}")
        try:
            written = self.provider.download(info.download_url, part)
        except Exception:
            part.unlink(missing_ok=True)
            raise
        if written != info.artifact.size:
            part.unlink(missing_ok=True)
            raise DownloadError(
                f"downloaded size {written} does not match manifest size "
                f"{info.artifact.size} for {info.artifact.name}")
        try:
            verify_checksum(part, info.artifact.sha256, info.artifact.size)
        except VerificationError:
            part.unlink(missing_ok=True)
            raise
        part.replace(dest)
        self._log(f"verified {dest} sha256={info.artifact.sha256}")
        return dest

    # -- apply ---------------------------------------------------------------
    def prepare_backup(self, install_dir: str | Path | None = None) -> Path:
        """Back up the current install tree before any replacement."""
        backup = installer_mod.backup_install(install_dir)
        self._log(f"install backup created: {backup}")
        return backup

    def apply(self, info: UpdateInfo, installer_path: str | Path, *, pid: int | None = None,
              relaunch: bool = True) -> dict:
        """Back up, then hand off to the isolated Updater helper.

        Returns the pending-state payload written to
        ``<update_dir>/pending.json``.  The helper waits for *pid*
        (default: this process) to exit before running the installer.
        """
        import os

        installer_path = Path(installer_path)
        if not installer_path.is_file():
            raise UpdateError(f"installer not found: {installer_path}")
        # Re-verify immediately before handoff: the file that will run
        # must be the file whose digest the manifest promised.
        verify_checksum(installer_path, info.artifact.sha256, info.artifact.size)
        backup = self.prepare_backup()
        state: dict[str, str] = {
            "status": "pending",
            "product": "Enumerator",
            "from_version": self.current_version,
            "to_version": info.latest_version,
            "installer": str(installer_path),
            "sha256": info.artifact.sha256,
            "backup": str(backup),
            "started_at": _utcnow(),
        }
        state_path = update_dir() / "pending.json"
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
        app_exe = install_root() / "Enumerator.exe"
        args = [
            "--installer", str(installer_path),
            "--install-dir", str(install_root()),
            "--pid", str(pid if pid is not None else os.getpid()),
            "--app-exe", str(app_exe),
            "--log-file", str(update_dir() / "updates.log"),
            "--state-file", str(update_dir() / "last_result.json"),
        ]
        if relaunch:
            args.append("--relaunch")
        proc = installer_mod.launch_helper(args, log_file=update_dir() / "updates.log")
        self._log(f"updater helper launched pid={proc.pid} for version {info.latest_version}")
        state["helper_pid"] = str(proc.pid)
        return state

    def rollback(self, *, pid: int | None = None, relaunch: bool = True) -> dict:
        """Restore the most recent pre-update backup via the helper."""
        import os

        backup = installer_mod.latest_backup()
        if backup is None:
            raise UpdateError("no install backup found to roll back to")
        args = [
            "--rollback",
            "--backup", str(backup),
            "--install-dir", str(install_root()),
            "--pid", str(pid if pid is not None else os.getpid()),
            "--app-exe", str(install_root() / "Enumerator.exe"),
            "--log-file", str(update_dir() / "updates.log"),
            "--state-file", str(update_dir() / "last_result.json"),
        ]
        if relaunch:
            args.append("--relaunch")
        proc = installer_mod.launch_helper(args, log_file=update_dir() / "updates.log")
        self._log(f"rollback helper launched pid={proc.pid} backup={backup}")
        return {"status": "rollback_pending", "backup": str(backup), "helper_pid": proc.pid}


def check_for_update(cfg=None, **kwargs) -> UpdateInfo:
    """Convenience one-shot check used by the CLI and the startup notice."""
    return UpdateService(cfg, **kwargs).check()


__all__ = ["UpdateService", "check_for_update"]
