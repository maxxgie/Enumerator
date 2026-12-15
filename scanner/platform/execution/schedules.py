"""Unified AEK schedule service (single firing loop, payloads preserved)."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from ..infra.tasks import next_cron_run


def _parse_payload(value) -> dict:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        loaded = json.loads(value)
        return loaded if isinstance(loaded, dict) else {"value": loaded}
    except (TypeError, ValueError):
        return {}


def _schedule_payload(sch: dict) -> dict:
    """Payload may arrive parsed (get_schedule) or raw/missing (legacy rows)."""
    if "payload" in sch:
        return _parse_payload(sch.get("payload"))
    return {}


class ScheduleService:
    """Fires due DB schedules into a queue/enqueue callable, exactly once each.

    ``enqueue`` is any callable ``(task_name, payload) -> object``; in
    production this is ``TaskQueue.enqueue`` or an ExecutionService adapter.
    Missed firings are skipped, never burst: next_run is recomputed from now.
    """

    def __init__(self, db, enqueue=None):
        self.db = db
        self.enqueue = enqueue

    def due(self, now: datetime | None = None) -> list[dict]:
        now = now or datetime.now(UTC)
        fired: list[dict] = []
        for sch in self.db.list_schedules():
            if not sch.get("enabled"):
                continue
            nxt_raw = sch.get("next_run")
            if not nxt_raw:
                continue
            try:
                nxt = datetime.fromisoformat(nxt_raw)
            except ValueError:
                continue
            if nxt.tzinfo is None:
                nxt = nxt.replace(tzinfo=UTC)
            if nxt > now:
                continue
            payload = _schedule_payload(sch)
            # list_schedules historically omitted payload; recover via get_schedule
            if not payload and hasattr(self.db, "get_schedule"):
                full = self.db.get_schedule(sch["name"])
                if full:
                    payload = _parse_payload(full.get("payload"))
            if self.enqueue is not None:
                self.enqueue(sch["task_name"], payload)
            self.db.mark_schedule_run(
                sch["name"], next_cron_run(sch["cron"], after=now).isoformat())
            fired.append({"name": sch["name"], "task_name": sch["task_name"],
                          "payload": payload})
        return fired

    def tick(self, now: datetime | None = None) -> list[dict]:
        return self.due(now)
