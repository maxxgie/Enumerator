"""Report/task scheduler — run due schedules persisted in the database.

Schedules carry an explicit ``next_run`` ISO timestamp. A schedule with
``next_run=None`` is due immediately. After a run the schedule is one-shot by
default (disabled); pass ``next_run_fn`` to compute a recurring next run from
the schedule's cron string. ``default_next_run`` supports both the legacy
``every <n> <unit>`` form and standard 5-field cron expressions.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from croniter import croniter


def _now() -> datetime:
    return datetime.now(UTC)


def default_next_run(cron: str, after: datetime) -> datetime | None:
    """Compute the next run time from ``every <n> <unit>`` or a 5-field cron.

    Returns None for an empty or invalid expression so the caller can treat it
    as one-shot or report the schedule as invalid.
    """
    parts = (cron or "").strip()
    if not parts:
        return None
    fields = parts.split()
    if len(fields) == 3 and fields[0] == "every":
        try:
            n = int(fields[1])
        except ValueError:
            return None
        if n <= 0:
            return None
        unit = fields[2].lower()
        delta = {"s": timedelta(seconds=n), "m": timedelta(minutes=n),
                 "h": timedelta(hours=n), "d": timedelta(days=n)}.get(unit)
        return after + delta if delta else None
    try:
        if not croniter.is_valid(parts):
            return None
        base = after if after.tzinfo is not None else after.replace(tzinfo=UTC)
        nxt = croniter(parts, base).get_next(datetime)
    except (KeyError, TypeError, ValueError):
        return None
    if nxt.tzinfo is None:
        nxt = nxt.replace(tzinfo=base.tzinfo)
    return nxt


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
        except Exception as exc:
            result, status = str(exc), "error"
        nxt = None
        if next_run_fn is not None:
            nxt_dt = next_run_fn(sch.get("cron", ""), _now())
            nxt = nxt_dt.isoformat() if nxt_dt else None
        db.mark_schedule_run(name, nxt)
        if nxt is None:
            db.set_schedule_enabled(name, False)
        out.append({"name": name, "task_name": sch["task_name"],
                    "status": status, "result": result, "next_run": nxt})
    return out


__all__ = ["default_next_run", "run_due"]
