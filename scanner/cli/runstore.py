"""Persistent run history and resume state for operator workflows.

Runs are stored as JSON records under ``run:<id>`` metadata keys with a
``run:index`` list, using the same ``Database.set_meta``/``get_meta`` helpers
the workflow engine already relies on. No new tables are introduced and no
scanning logic is duplicated.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from ..core.db import Database

_INDEX_KEY = "run:index"
_PREFIX = "run:"


def _now() -> str:
    return datetime.now(UTC).isoformat()


class RunStore:
    """Create, update, list, and resume operator runs."""

    def __init__(self, db: Database):
        self.db = db

    def _index(self) -> list[str]:
        raw = self.db.get_meta(_INDEX_KEY, "")
        if not raw:
            return []
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return []

    def _write_index(self, ids: list[str]) -> None:
        self.db.set_meta(_INDEX_KEY, json.dumps(ids))

    def start(self, program_id: int, root: str, modules: list[str],
              label: str = "") -> str:
        run_id = uuid.uuid4().hex[:12]
        record = {
            "id": run_id, "program_id": program_id, "root": root,
            "modules": list(modules), "label": label or root,
            "status": "running", "started_at": _now(),
            "updated_at": _now(), "results": [],
        }
        self.db.set_meta(_PREFIX + run_id, json.dumps(record))
        ids = self._index()
        ids.insert(0, run_id)
        self._write_index(ids)
        return run_id

    def get(self, run_id: str) -> dict | None:
        raw = self.db.get_meta(_PREFIX + run_id, "")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:  # noqa: BLE001
            return None

    def append(self, run_id: str, result: dict) -> None:
        record = self.get(run_id)
        if not record:
            return
        record.setdefault("results", []).append(result)
        record["updated_at"] = _now()
        self.db.set_meta(_PREFIX + run_id, json.dumps(record))

    def finish(self, run_id: str, status: str) -> None:
        record = self.get(run_id)
        if not record:
            return
        record["status"] = status
        record["updated_at"] = _now()
        self.db.set_meta(_PREFIX + run_id, json.dumps(record))

    def list(self, program_id: int | None = None,
             root: str | None = None, limit: int = 50) -> list[dict]:
        out: list[dict] = []
        for run_id in self._index():
            record = self.get(run_id)
            if not record:
                continue
            if program_id is not None and record.get("program_id") != program_id:
                continue
            if root is not None and record.get("root") != root:
                continue
            out.append(record)
            if len(out) >= limit:
                break
        return out

    def pending(self, run_id: str) -> list[str]:
        """Modules from a run that have not completed (for resume)."""
        record = self.get(run_id)
        if not record:
            return []
        done = {r["module"] for r in record.get("results", [])
                if r.get("status") in ("completed", "skipped")}
        return [m for m in record.get("modules", []) if m not in done]

    def clear(self, run_id: str) -> bool:
        record = self.get(run_id)
        if not record:
            return False
        ids = [i for i in self._index() if i != run_id]
        self._write_index(ids)
        # Best-effort removal of the record key.
        try:
            with self.db.session() as s:
                from ..core.db import Meta

                row = s.get(Meta, _PREFIX + run_id)
                if row:
                    s.delete(row)
                    s.commit()
        except Exception:  # noqa: BLE001
            return True
        return True