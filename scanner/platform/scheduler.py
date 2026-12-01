"""Report/task scheduler — run due schedules persisted in the database.

Schedules carry an explicit ``next_run`` ISO timestamp (no cron parsing). A
schedule with ``next_run=None`` is due immediately. After a run the schedule is
one-shot by default (disabled); pass ``next_run_fn`` to compute a recurring
next run from the schedule's cron string.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta


def _now() -> datetime:
    return datetime.now(UTC)


def default_next_run(cron: str, after: datetime) -> datetime | None:
    """Minimal recurring support: ``every <n> <unit>`` (s/m/h/d) only.

    Returns None for anything else so the caller can treat it as one-shot.
    """
    parts = (cron or "").split()
    if len(parts) == 3 and parts[0] == "every":
        try:
            n = int(parts[1])
        except ValueError:
            return None
        unit = parts[2].lower()
        delta = {"s": timedelta(seconds=n), "m": timedelta(minutes=n),
                 "h": timedelta(hours=n), "d": timedelta(days=n)}.get(unit)
        return after + delta if delta else None
    return None


def run_due(db, runner, *, now_iso: str | None = None,
            next_run_fn=default_next_run) -> list[dict]:
    """Execute every due schedule via ``runner(task_name, payload)``.

    Returns a list of ``{name, task_name, status, result|error}`` records.
    """
    out: list[dict] = []
    for sch in db.due_schedules(now_iso):
        name = sch["name"]
        try:
            result = runner(sch["task_name"], sch.get("payload") or {})
            status = "ok"
        except Exception as exc:  # noqa: BLE001
            result, status = str(exc), "error"
        nxt = None
        if status == "ok" and next_run_fn is not None:
            nxt_dt = next_run_fn(sch.get("cron", ""), _now())
            nxt = nxt_dt.isoformat() if nxt_dt else None
        db.mark_schedule_run(name, nxt)
        if nxt is None:
            db.set_schedule_enabled(name, False)
        out.append({"name": name, "task_name": sch["task_name"],
                    "status": status, "result": result, "next_run": nxt})
    return out


__all__ = ["default_next_run", "run_due"]