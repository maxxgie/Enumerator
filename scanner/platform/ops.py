"""Enterprise operations center (Phase 7).

System health center, feature flags, maintenance mode, background task
monitoring, diagnostics bundle, announcements, upgrade management, local
telemetry and configuration health checks. File/DB-backed, offline.
"""

from __future__ import annotations

import json
import platform
import threading
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from ..core.db import Database


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class BackgroundTask:
    def __init__(self, name: str, func, interval: float = 1.0):
        self.name = name
        self.func = func
        self.interval = interval
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.runs = 0
        self.last_error: str | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.func()
                self.runs += 1
                self.last_error = None
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)
            self._stop.wait(self.interval)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict:
        return {"name": self.name, "runs": self.runs,
                "running": bool(self._thread and self._thread.is_alive()),
                "last_error": self.last_error, "interval": self.interval}


class OpsCenter:
    def __init__(self, db: Database, config_path: str | Path,
                 report_dir: str | Path = "reports"):
        self.db = db
        self.config_path = Path(config_path)
        self.dir = Path(report_dir) / "ops"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.flags_path = self.dir / "flags.json"
        self.tasks: dict[str, BackgroundTask] = {}

    def _load(self, path: Path, default):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return default

    def _save(self, path: Path, data) -> None:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ---- health center ----
    def health(self) -> dict:
        from ..core.resources import ResourceMonitor
        integ = self.db.integrity_check()
        return {
            "ts": _now(),
            "platform": platform.platform(),
            "python": platform.python_version(),
            "database": {"healthy": integ["ok"], "detail": integ["detail"],
                         "schema_version": self.db.schema_version()},
            "resources": ResourceMonitor().sample(),
            "config": self.config_health(),
            "maintenance": self.is_maintenance(),
        }

    def config_health(self) -> dict:
        try:
            from ..core.config import load_config
            load_config(self.config_path)
            return {"ok": True}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}

    # ---- feature flags ----
    def set_flag(self, name: str, enabled: bool) -> None:
        flags = self._load(self.flags_path, {})
        flags[name] = enabled
        self._save(self.flags_path, flags)

    def flag(self, name: str) -> bool:
        return bool(self._load(self.flags_path, {}).get(name, False))

    def flags(self) -> dict:
        return self._load(self.flags_path, {})

    # ---- maintenance mode ----
    def set_maintenance(self, enabled: bool, message: str = "") -> None:
        self._save(self.dir / "maintenance.json",
                   {"enabled": enabled, "message": message, "ts": _now()})

    def is_maintenance(self) -> bool:
        return bool(self._load(self.dir / "maintenance.json", {})
                    .get("enabled", False))

    # ---- background task monitoring ----
    def register_task(self, name: str, func, interval: float = 1.0) -> dict:
        task = BackgroundTask(name, func, interval)
        self.tasks[name] = task
        return task.status()

    def start_task(self, name: str) -> dict:
        self.tasks[name].start()
        return self.tasks[name].status()

    def stop_task(self, name: str) -> dict:
        self.tasks[name].stop()
        return self.tasks[name].status()

    def task_status(self) -> list[dict]:
        return [t.status() for t in self.tasks.values()]

    # ---- announcements ----
    def announce(self, message: str, level: str = "info") -> dict:
        data = self._load(self.dir / "announcements.json", [])
        item = {"message": message, "level": level, "ts": _now()}
        data.append(item)
        self._save(self.dir / "announcements.json", data)
        return item

    def announcements(self) -> list[dict]:
        return self._load(self.dir / "announcements.json", [])

    # ---- upgrade management ----
    def current_version(self) -> str:
        return self._load(self.dir / "version.json", {}).get("version", "0.5")

    def apply_upgrade(self, version: str) -> dict:
        self._save(self.dir / "version.json",
                   {"version": version, "applied_at": _now()})
        return {"version": version, "applied_at": _now()}

    # ---- local telemetry ----
    def telemetry(self) -> dict:
        return self._load(self.dir / "telemetry.json", {})

    def record_telemetry(self, metric: str, value: float) -> None:
        data = self._load(self.dir / "telemetry.json", {})
        data[metric] = value
        data.setdefault("_ts", _now())
        self._save(self.dir / "telemetry.json", data)

    # ---- diagnostics bundle ----
    def diagnostics_bundle(self, dest: str | Path) -> str:
        dest = Path(dest)
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("health.json", json.dumps(self.health(), indent=2))
            z.writestr("flags.json", json.dumps(self.flags(), indent=2))
            z.writestr("tasks.json", json.dumps(self.task_status(), indent=2))
            z.writestr("announcements.json",
                       json.dumps(self.announcements(), indent=2))
            if self.config_path.exists():
                z.write(self.config_path, "config.yaml")
        return str(dest)