"""Runtime path resolution for development and installed layouts.

Development (repository checkout) keeps the historical behaviour: data
lives next to the working directory (``scanner.db``, ``reports/``,
``scanner/config.yaml``).  A frozen/installed build instead resolves
writable state under the per-user directories because the install
directory (``Program Files``) is not writable by unprivileged users:

* config  — ``%APPDATA%\\Enumerator``   (``~/.config/enumerator``)
* data/db — ``%LOCALAPPDATA%\\Enumerator`` (``~/.local/share/enumerator``)
* logs    — ``<data>/logs``
* cache   — ``<data>/cache``
* updates — ``<data>/updates`` (staged downloads, backups, state)

Every location can be overridden with an ``ENUMERATOR_*`` environment
variable (``ENUMERATOR_HOME`` sets one base for all of them), and the
database path still honours the historical ``SCANNER_DB`` variable.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

APP_NAME = "Enumerator"


def is_frozen() -> bool:
    """True when running from a PyInstaller-frozen executable."""
    return bool(getattr(sys, "frozen", False))


def install_root() -> Path:
    """Directory that holds the application (exe dir, or repo root in dev)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    # scanner/core/paths.py -> scanner/core -> scanner -> repo root.
    return Path(__file__).resolve().parents[2]


def resource_root() -> Path:
    """Directory bundled read-only resources are read from (``_MEIPASS``)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return install_root()


def _home_override() -> Path | None:
    value = os.environ.get("ENUMERATOR_HOME")
    return Path(value).expanduser() if value else None


def _appdata_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        return Path(base) / APP_NAME
    return Path.home() / ".config" / APP_NAME.lower()


def _localdata_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME.lower()


def user_config_dir() -> Path:
    override = os.environ.get("ENUMERATOR_CONFIG_DIR")
    if override:
        return Path(override).expanduser()
    home = _home_override()
    return (home / "config") if home else _appdata_dir()


def user_data_dir() -> Path:
    override = os.environ.get("ENUMERATOR_DATA_DIR")
    if override:
        return Path(override).expanduser()
    home = _home_override()
    return (home / "data") if home else _localdata_dir()


def user_log_dir() -> Path:
    override = os.environ.get("ENUMERATOR_LOG_DIR")
    if override:
        return Path(override).expanduser()
    return user_data_dir() / "logs"


def cache_dir() -> Path:
    override = os.environ.get("ENUMERATOR_CACHE_DIR")
    if override:
        return Path(override).expanduser()
    return user_data_dir() / "cache"


def update_dir() -> Path:
    override = os.environ.get("ENUMERATOR_UPDATE_DIR")
    if override:
        return Path(override).expanduser()
    return user_data_dir() / "updates"


def reports_dir() -> Path:
    """Reports output: cwd-relative in dev, per-user data dir when frozen."""
    if is_frozen():
        return user_data_dir() / "reports"
    return Path("reports")


def default_db_path() -> Path:
    """Default database path (``SCANNER_DB`` wins, then frozen/dev rules)."""
    env = os.environ.get("SCANNER_DB")
    if env:
        return Path(env)
    if is_frozen():
        return user_data_dir() / "scanner.db"
    return Path("scanner.db")


def bundled_config_candidates() -> list[Path]:
    """Config locations shipped with the application, in priority order."""
    return [
        install_root() / "config" / "config.yaml",
        resource_root() / "scanner" / "config.yaml",
        resource_root() / "config.yaml",
    ]


def default_config_path() -> Path:
    """Resolve the default config: env, user config, then bundled config."""
    env = os.environ.get("SCANNER_CONFIG")
    if env:
        return Path(env)
    user_cfg = user_config_dir() / "config.yaml"
    if user_cfg.exists():
        return user_cfg
    for candidate in bundled_config_candidates():
        if candidate.exists():
            return candidate
    if not is_frozen():
        # Historical dev default.
        return Path("scanner/config.yaml")
    return user_cfg


def bundled_config_source() -> Path | None:
    """First existing bundled config (used to seed a user config)."""
    for candidate in bundled_config_candidates():
        if candidate.exists():
            return candidate
    dev_default = install_root() / "scanner" / "config.yaml"
    return dev_default if dev_default.exists() else None


def seed_user_config() -> Path:
    """Copy the bundled config into the user config dir if none exists yet.

    Returns the user config path (existing file is never overwritten).
    """
    dest = user_config_dir() / "config.yaml"
    if dest.exists():
        return dest
    src = bundled_config_source()
    if src is None:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    return dest


def gui_dist_path() -> Path:
    """Locate the built GUI bundle for the GUI server."""
    candidates = [
        install_root() / "gui" / "dist",
        resource_root() / "gui" / "dist",
        Path("gui/dist"),
    ]
    for candidate in candidates:
        if candidate.is_dir():
            return candidate
    return candidates[0]


def ensure_user_dirs() -> dict[str, Path]:
    """Create the per-user runtime directories and return them by role."""
    dirs = {
        "config": user_config_dir(),
        "data": user_data_dir(),
        "logs": user_log_dir(),
        "cache": cache_dir(),
        "updates": update_dir(),
        "reports": user_data_dir() / "reports",
    }
    for path in dirs.values():
        path.mkdir(parents=True, exist_ok=True)
    return dirs


def describe_paths() -> dict[str, str]:
    """Human-readable snapshot of every resolved path (for CLI/docs)."""
    return {
        "frozen": str(is_frozen()),
        "install_root": str(install_root()),
        "resource_root": str(resource_root()),
        "config_dir": str(user_config_dir()),
        "data_dir": str(user_data_dir()),
        "log_dir": str(user_log_dir()),
        "cache_dir": str(cache_dir()),
        "update_dir": str(update_dir()),
        "db_path": str(default_db_path()),
        "config_path": str(default_config_path()),
        "reports_dir": str(reports_dir()),
        "gui_dist": str(gui_dist_path()),
    }


__all__ = [
    "APP_NAME",
    "bundled_config_candidates",
    "bundled_config_source",
    "cache_dir",
    "default_config_path",
    "default_db_path",
    "describe_paths",
    "ensure_user_dirs",
    "gui_dist_path",
    "install_root",
    "is_frozen",
    "reports_dir",
    "resource_root",
    "seed_user_config",
    "update_dir",
    "user_config_dir",
    "user_data_dir",
    "user_log_dir",
]
