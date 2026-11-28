"""Continuous monitoring — diff two scans, detect new/removed/changed takeover risk."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class Monitor:
    def __init__(self, report_dir: str | Path):
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.snapshot = self.dir / "monitor_snapshot.json"
        self.timeline = self.dir / "monitor_timeline.jsonl"

    def _load(self) -> dict:
        if self.snapshot.exists():
            try:
                return json.loads(self.snapshot.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                pass
        return {"hosts": {}, "ts": None}

    def diff(self, root: str, results: list[dict]) -> dict:
        prev = self._load()
        prev_hosts: dict = prev.get("hosts", {})
        curr = {r["subdomain"]: r for r in results}

        added = [h for h in curr if h not in prev_hosts]
        removed = [h for h in prev_hosts if h not in curr]
        new_risk = [h for h in curr
                    if curr[h]["status"] in ("vulnerable", "needs_manual_verification")
                    and prev_hosts.get(h, {}).get("status") not in ("vulnerable", "needs_manual_verification")]
        changed = [h for h in curr if h in prev_hosts
                   and prev_hosts[h].get("status") != curr[h]["status"]]

        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "root": root,
            "added": added,
            "removed": removed,
            "new_takeover_risk": new_risk,
            "changed": changed,
            "total": len(curr),
        }
        with self.timeline.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
        self.snapshot.write_text(json.dumps({"hosts": curr, "ts": event["ts"]}, indent=2),
                                 encoding="utf-8")
        return event


class ScanScheduler:
    """Interval-based scan scheduler with persistent next-run tracking.

    Schedules are stored as JSON so they survive restarts. ``due()`` returns the
    roots whose next run time has elapsed and advances their schedule.
    """

    def __init__(self, report_dir: str | Path):
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "schedule.json"
        self.data: dict = {}
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                self.data = {}

    def schedule(self, root: str, interval_seconds: int) -> None:
        import time
        self.data[root] = {"interval": interval_seconds,
                           "next_run": time.time() + interval_seconds}
        self._save()

    def unschedule(self, root: str) -> None:
        self.data.pop(root, None)
        self._save()

    def due(self) -> list[str]:
        import time
        now = time.time()
        out = []
        for root, cfg in self.data.items():
            if cfg["next_run"] <= now:
                out.append(root)
                cfg["next_run"] = now + cfg["interval"]
        self._save()
        return out

    def next_run(self, root: str) -> float | None:
        cfg = self.data.get(root)
        return cfg["next_run"] if cfg else None

    def _save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")