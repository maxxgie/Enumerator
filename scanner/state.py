"""Resumable scan state — atomic JSON checkpoints keyed by host."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any


class ScanState:
    def __init__(self, root: str, report_dir: str | Path):
        self.root = root
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        safe = root.replace(".", "_").replace("/", "_")
        self.path = self.dir / f"state_{safe}.json"
        self.data: dict[str, Any] = {"root": root, "completed": {}, "records": {}}

    def load(self) -> bool:
        if not self.path.exists():
            return False
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
            return True
        except Exception:  # noqa: BLE001
            self.data = {"root": self.root, "completed": {}, "records": {}}
            return False

    def is_done(self, host: str) -> bool:
        return host in self.data["completed"]

    def mark_done(self, host: str, result: dict) -> None:
        self.data["completed"][host] = result.get("status", "done")
        self.data["records"][host] = result

    def record(self, host: str, record: dict) -> None:
        self.data["records"][host] = record

    def _atomic_write(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def checkpoint(self) -> None:
        self._atomic_write()

    def results(self) -> list[dict]:
        return list(self.data["records"].values())