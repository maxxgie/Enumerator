"""Installer launch, pre-update backup, and rollback helpers.

The application process never installs over itself: downloads are
verified by the update service, the install directory is backed up,
and the actual replacement is handed to the isolated ``Updater``
helper process (see ``helper.py``), which waits for this process to
exit before running the installer.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from ...core.paths import install_root, update_dir
from .models import UpdateError

# Directories inside the install root that hold user/runtime state and
# must never be backed up into, or restored from, an install backup.
EXCLUDED_DIRS = {
    "data", "logs", "cache", "updates", "reports", "workspaces",
    "__pycache__", ".git", "node_modules", "venv", ".venv",
}

_HELPER_NAME = "Updater.exe"


def installer_command(installer: str | Path, *, log_file: str | Path | None = None) -> list[str]:
    """Silent-install command line for a downloaded installer."""
    path = str(installer)
    suffix = Path(path).suffix.lower()
    if suffix == ".msi":
        cmd = ["msiexec", "/i", path, "/qn", "/norestart"]
        if log_file:
            cmd += ["/l*v", str(log_file)]
        return cmd
    if suffix == ".exe":
        cmd = [path, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
        if log_file:
            cmd += [f"/LOG={log_file}"]
        return cmd
    raise UpdateError(f"unsupported installer type: {path!r} (expected .exe or .msi)")


def find_helper_exe() -> Path | None:
    """Locate the bundled ``Updater.exe`` helper, if this build has one."""
    candidates = [install_root() / _HELPER_NAME]
    meipass = cast(str | None, getattr(sys, "_MEIPASS", None))
    if meipass:
        candidates.insert(0, Path(meipass) / _HELPER_NAME)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def backups_dir() -> Path:
    return update_dir() / "backups"


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%d_%H%M%S")


def backup_install(install_dir: str | Path | None = None,
                   dest_root: str | Path | None = None) -> Path:
    """Copy the install tree (minus user state) to a timestamped backup.

    Returns the backup directory.  This is the rollback source: it is
    taken *before* the installer runs, so user data (which lives
    outside the install tree or in excluded subdirectories) is never
    part of it.
    """
    src = Path(install_dir) if install_dir else install_root()
    root = Path(dest_root) if dest_root else backups_dir()
    dest = root / f"install_{_stamp()}"
    dest.mkdir(parents=True, exist_ok=False)

    def _ignore(directory: str, names: list[str]) -> list[str]:
        ignored = []
        for name in names:
            if name in EXCLUDED_DIRS or name.endswith((".db", ".log")):
                ignored.append(name)
        return ignored

    shutil.copytree(src, dest, dirs_exist_ok=True, ignore=_ignore)
    return dest


def latest_backup(dest_root: str | Path | None = None) -> Path | None:
    root = Path(dest_root) if dest_root else backups_dir()
    if not root.is_dir():
        return None
    candidates = sorted(p for p in root.glob("install_*") if p.is_dir())
    return candidates[-1] if candidates else None


def restore_backup(backup: str | Path, install_dir: str | Path | None = None) -> Path:
    """Merge a backup back over the install tree (rollback).

    Only files present in the backup are copied; excluded user-state
    directories are never touched.  Files added by the newer install
    but absent from the backup are left in place (the next installer
    run reconciles the tree) — restoring is a best-effort return to
    the previous binaries, not a filesystem rewind.
    """
    src = Path(backup)
    if not src.is_dir():
        raise UpdateError(f"backup directory not found: {src}")
    dest = Path(install_dir) if install_dir else install_root()
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        if rel.parts and rel.parts[0] in EXCLUDED_DIRS:
            continue
        target = dest / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif item.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    return dest


def launch_helper(args: list[str], *, log_file: Path) -> subprocess.Popen:
    """Start the isolated Updater helper detached from this process."""
    helper = find_helper_exe()
    log_file.parent.mkdir(parents=True, exist_ok=True)
    if helper is not None:
        cmd = [str(helper), *args]
    elif getattr(sys, "frozen", False):
        raise UpdateError("Updater helper is missing next to the application executable")
    else:
        cmd = [sys.executable, "-m", "scanner.platform.updater.helper", *args]
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    try:
        return subprocess.Popen(cmd, **kwargs)
    except OSError as exc:
        raise UpdateError(f"failed to launch updater helper: {exc}") from exc


__all__ = [
    "EXCLUDED_DIRS",
    "backup_install",
    "backups_dir",
    "find_helper_exe",
    "installer_command",
    "latest_backup",
    "launch_helper",
    "restore_backup",
]
