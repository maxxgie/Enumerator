"""CLI commands for version reporting and manual updates.

``enumerator version``       — print version/runtime information.
``enumerator check-update``  — fetch, verify, and report (no changes).
``enumerator update``        — confirmed download + verify + backup,
                               then hand off to the isolated Updater
                               helper (use ``--download-only`` to stop
                               before any installation is launched).
``enumerator rollback``      — restore the latest pre-update backup.

No command here ever installs silently: ``update`` requires
confirmation unless ``--yes`` is passed, and every artifact is
checksum-verified (and the manifest signature-verified when a trusted
key is configured) before use.
"""

from __future__ import annotations

from typing import cast

import json
import sys
from pathlib import Path

import click

from ..core.config import UpdateConfig, load_config
from ..core.paths import default_config_path, describe_paths
from ..platform.updater import UpdateService
from ..platform.updater.models import UpdateError
from ..version import PRODUCT_NAME, VERSION


def _load_update_config(config_path: str | None) -> UpdateConfig:
    path = Path(config_path) if config_path else default_config_path()
    if path.is_file():
        return load_config(path).update
    return UpdateConfig(timeout_seconds=30.0, retries=2)


def _service(config_path: str | None, *, channel: str | None = None,
             repository: str | None = None, allow_downgrade: bool = False) -> UpdateService:
    cfg = _load_update_config(config_path)
    overrides: dict = {}
    if channel:
        overrides["channel"] = channel
    if repository:
        overrides["repository"] = repository
    if allow_downgrade:
        overrides["allow_downgrade"] = True
    if overrides:
        cfg = cfg.model_copy(update=overrides)
    return UpdateService(cfg)


@click.command("version")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON.")
def version_cmd(as_json: bool) -> None:
    """Show the Enumerator version and runtime path layout."""
    payload = {
        "product": PRODUCT_NAME,
        "version": VERSION,
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "paths": describe_paths(),
    }
    if as_json:
        click.echo(json.dumps(payload, indent=2))
        return
    click.echo(f"{PRODUCT_NAME} {VERSION}")
    click.echo(f"Python: {payload['python']}")
    click.echo(f"Executable: {payload['executable']}")
    for key, value in cast(dict[str, str], payload["paths"]).items():
        click.echo(f"  {key}: {value}")


@click.command("check-update")
@click.option("--config", default=None, help="Config path (default: resolved default).")
@click.option("--channel", default=None, help="Release channel (default: config).")
@click.option("--repository", default=None, help="GitHub owner/repo (default: config).")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable JSON.")
def check_update_cmd(config: str | None, channel: str | None,
                     repository: str | None, as_json: bool) -> None:
    """Check for a newer release without downloading anything."""
    try:
        info = _service(config, channel=channel, repository=repository).check()
    except UpdateError as exc:
        if as_json:
            click.echo(json.dumps({"error": str(exc)}))
        else:
            click.echo(f"Update check failed: {exc}", err=True)
        raise SystemExit(2)
    if as_json:
        click.echo(json.dumps(info.to_dict(), indent=2))
        return
    if info.update_available:
        click.echo(f"Update available: {info.current_version} -> {info.latest_version}")
        click.echo(f"  artifact: {info.artifact.name} ({info.artifact.size} bytes)")
        click.echo(f"  sha256:   {info.artifact.sha256}")
        click.echo("Run `enumerator update` to download and install it.")
    elif info.latest_version != info.current_version:
        click.echo(f"Latest release is {info.latest_version} (current {info.current_version}); "
                   "downgrades are disabled (see update.allow_downgrade).")
    else:
        click.echo(f"Enumerator is up to date ({info.current_version}).")


@click.command("update")
@click.option("--config", default=None, help="Config path (default: resolved default).")
@click.option("--channel", default=None, help="Release channel (default: config).")
@click.option("--repository", default=None, help="GitHub owner/repo (default: config).")
@click.option("--artifact", default=None, help="Artifact filename from the manifest.")
@click.option("--allow-downgrade", is_flag=True, help="Allow installing an older release.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
@click.option("--download-only", is_flag=True,
              help="Download and verify only; do not launch the installer.")
def update_cmd(config: str | None, channel: str | None, repository: str | None,
               artifact: str | None, allow_downgrade: bool, yes: bool,
               download_only: bool) -> None:
    """Download, verify, and install the latest release (manual)."""
    service = _service(config, channel=channel, repository=repository,
                       allow_downgrade=allow_downgrade)
    try:
        info = service.check(artifact_name=artifact)
        if not info.update_available:
            click.echo(f"No update to install (current {info.current_version}, "
                       f"latest {info.latest_version}).")
            return
        click.echo(f"Updating {info.current_version} -> {info.latest_version}")
        click.echo(f"  artifact: {info.artifact.name} ({info.artifact.size} bytes)")
        click.echo(f"  sha256:   {info.artifact.sha256}")
        if not yes and not click.confirm("Download and install this update?", default=False):
            click.echo("Aborted by user.")
            return
        installer_path = service.download(info)
        click.echo(f"Downloaded and verified: {installer_path}")
        if download_only:
            click.echo("Download-only mode: installer was NOT launched. "
                       "Run it manually or re-run update without --download-only.")
            return
        state = service.apply(info, installer_path)
        click.echo(f"Install backup: {state['backup']}")
        click.echo("Updater helper launched; Enumerator will now exit so the "
                   "installer can replace files, then relaunch automatically.")
    except UpdateError as exc:
        click.echo(f"Update failed: {exc}", err=True)
        raise SystemExit(2)


@click.command("rollback")
@click.option("--config", default=None, help="Config path (default: resolved default).")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
def rollback_cmd(config: str | None, yes: bool) -> None:
    """Restore the most recent pre-update install backup."""
    service = _service(config)
    try:
        if not yes and not click.confirm(
                "Restore the most recent install backup? Enumerator will exit "
                "while files are restored.", default=False):
            click.echo("Aborted by user.")
            return
        result = service.rollback()
        click.echo(f"Rollback launched from backup: {result['backup']}")
        click.echo("Enumerator will now exit while files are restored, then relaunch.")
    except UpdateError as exc:
        click.echo(f"Rollback failed: {exc}", err=True)
        raise SystemExit(2)


def maybe_notify_update() -> None:
    """Best-effort availability notice when ``update.auto_check`` is on.

    Never raises, never downloads, and never runs on the
    version/check/update/rollback commands themselves.
    """
    try:
        cfg = _load_update_config(None)
        if not cfg.enabled or not cfg.auto_check:
            return
        info = UpdateService(cfg).check()
        if info.update_available:
            click.echo(
                f"[update] Enumerator {info.latest_version} is available "
                f"(you have {info.current_version}). Run `enumerator update`.",
                err=True)
    except Exception:
        return


__all__ = [
    "check_update_cmd",
    "maybe_notify_update",
    "rollback_cmd",
    "update_cmd",
    "version_cmd",
]
