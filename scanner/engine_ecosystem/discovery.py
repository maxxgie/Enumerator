"""Engine discovery for Linux environments.

Scans common locations for installed security engines and records their
availability, path, version and capabilities. Enumerator orchestrates the
official binaries; it does not reimplement them.
"""

from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path
from typing import Any

from .catalog import ENGINE_CATALOG, catalog_entry
from .installer import EngineInstaller


_DISCOVERY_VERSION_TIMEOUT = 2.0


class EngineDiscoveryService:
    """Discover installed security engines on a Linux system."""

    SEARCH_DIRS: tuple[str, ...] = (
        "/usr/bin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/sbin",
        "/sbin",
        "/opt/tools",
        "/opt",
        "/snap/bin",
        "/usr/local/cargo/bin",
        os.path.expanduser("~/go/bin"),
        os.path.expanduser("~/.local/bin"),
        os.path.expanduser("~/.cargo/bin"),
        "/root/go/bin",
        "/root/.local/bin",
        "/root/.cargo/bin",
    )

    def __init__(self, installer: EngineInstaller | None = None) -> None:
        self.installer = installer or EngineInstaller()
        self._cache: dict[str, dict[str, Any]] = {}

    def search_dirs(self) -> list[str]:
        dirs: list[str] = []
        for part in os.environ.get("PATH", "").split(os.pathsep):
            if part and part not in dirs:
                dirs.append(part)
        for d in self.SEARCH_DIRS:
            if d not in dirs:
                dirs.append(d)
        return dirs

    def _find_binary(self, engine_id: str) -> str | None:
        entry = catalog_entry(engine_id)
        base_names = list(entry.binary_names) if entry and entry.binary_names else [engine_id]
        names = list(base_names)
        if "win" in __import__("platform").system().lower():
            for n in base_names:
                if not str(n).lower().endswith(".exe"):
                    names.append(f"{n}.exe")
        # PATH first
        for name in names:
            found = shutil.which(name)
            if found:
                return found
        # Common directories
        for name in names:
            for d in self.search_dirs():
                cand = Path(d) / name
                if cand.is_file():
                    return str(cand)
        # Managed engines dir
        try:
            return self.installer.locate_binary(engine_id)
        except Exception:
            return None

    def _check_version_with_timeout(self, engine_id: str, path: str) -> str:
        """Run a version check without letting a slow binary block discovery."""
        result: dict[str, str] = {"version": "unknown"}

        def _worker() -> None:
            try:
                value = self.installer.check_version(engine_id, path)
                result["version"] = value or "unknown"
            except Exception:
                result["version"] = "unknown"

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(_DISCOVERY_VERSION_TIMEOUT)
        if thread.is_alive():
            return "unknown"
        return result["version"] or "unknown"

    def discover_one(self, engine_id: str) -> dict[str, Any]:
        entry = catalog_entry(engine_id)
        path = self._find_binary(engine_id)
        installed = bool(path and Path(path).is_file())
        version = "unknown"
        if installed and path:
            version = self._check_version_with_timeout(engine_id, path)
        status = "available" if installed else "missing"
        return {
            "engine": engine_id,
            "name": entry.name if entry else engine_id,
            "status": status,
            "installed": installed,
            "path": path or "",
            "version": version or "unknown",
            "platform": "linux",
            "capabilities": list(entry.capabilities) if entry else [],
            "install_method": entry.install_method if entry else "manual",
            "install_hint": entry.install_hint if entry else "",
        }

    def discover(self) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for entry in ENGINE_CATALOG:
            info = self.discover_one(entry.engine_id)
            result[entry.engine_id] = info
        self._cache = result
        return result

    def get_binary(self, engine_id: str) -> str | None:
        if engine_id in self._cache:
            path = self._cache[engine_id].get("path") or ""
            if path and Path(path).is_file():
                return path
        info = self.discover_one(engine_id)
        self._cache[engine_id] = info
        path = info.get("path") or ""
        return path if path and Path(path).is_file() else None

    def all_engines(self) -> dict[str, dict[str, Any]]:
        if not self._cache:
            self.discover()
        return self._cache
