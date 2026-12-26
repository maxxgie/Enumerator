"""Automation workflow schedule runner and background daemon.

Runs due ``AutoSchedule`` rows through the real ``AutomationEngine`` and
records every execution in ``AutoScheduleRun`` so the GUI can show schedule
history and results.
"""

from __future__ import annotations
import os

import asyncio
import logging
from datetime import UTC, datetime

from .scheduler import default_next_run

logger = logging.getLogger("enumerator.infra.automation_scheduler")


def _now() -> datetime:
    return datetime.now(UTC)


def _next_iso(cron: str, after: datetime,
              next_run_fn=default_next_run) -> str | None:
    if next_run_fn is None:
        return None
    nxt = next_run_fn(cron, after)
    return nxt.isoformat() if nxt else None


def _notify_failure(db, schedule_id, workflow_id, error, attempts):
    """Best-effort notification of a failed scheduled workflow."""
    import urllib.request
    import json as _json
    # Look up notify settings from a fresh config is not available here;
    # rely on environment-provided webhook URLs.
    urls = []
    for env in ("ENUMERATOR_NOTIFY_WEBHOOK", "SLACK_WEBHOOK", "DISCORD_WEBHOOK"):
        v = os.environ.get(env)
        if v:
            urls.append(v)
    payload = _json.dumps({
        "text": f"Automation schedule {schedule_id} (workflow {workflow_id}) "
                f"failed: {error}. Attempts: {len(attempts)}.",
    }).encode("utf-8")
    for url in urls:
        try:
            req = urllib.request.Request(
                url, data=payload, headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5)
        except Exception:
            pass


def run_auto_schedule(db, schedule: dict | int, *, cfg: dict | None = None,
                      resume: bool = True,
                      now: datetime | None = None,
                      next_run_fn=default_next_run,
                      resume_from_run_id: int | None = None,
                      history_id: int | None = None,
                      max_retries: int | None = None,
                      retry_backoff: float | None = None,
                      notify: bool | None = None) -> dict:
    """Run one automation schedule now and advance its ``next_run``.

    Accepts a schedule dict (as returned by ``due_auto_schedules`` or
    ``list_auto_schedules``) or a schedule id. The workflow execution and the
    schedule history row are always persisted, including on failure.
    """
    if isinstance(schedule, int):
        found = db.get_auto_schedule(schedule)
        if found is None:
            return {"schedule_id": schedule, "status": "failed",
                    "error": f"schedule {schedule} not found"}
        schedule = found
    schedule_id = int(schedule["id"])
    workflow_id = int(schedule["workflow_id"])
    cron = str(schedule.get("cron") or "")
    started_at = now or _now()

    # Resolve retry settings.
    cfg_dict = cfg if isinstance(cfg, dict) else {}
    settings = cfg_dict.get("settings") if isinstance(cfg_dict.get("settings"), dict) else {}
    if max_retries is None:
        max_retries = int((settings or {}).get("auto_schedule_max_retries",
                            cfg_dict.get("auto_schedule_max_retries", 0)) or 0)
    if retry_backoff is None:
        retry_backoff = float((settings or {}).get(
            "auto_schedule_retry_backoff_seconds",
            cfg_dict.get("auto_schedule_retry_backoff_seconds", 5.0)) or 5.0)
    if notify is None:
        notify = bool((settings or {}).get(
            "auto_schedule_notify_on_failure",
            cfg_dict.get("auto_schedule_notify_on_failure", False)))

    # Prevent duplicate runs for the same schedule: skip if an active run exists.
    if history_id is None:
        try:
            existing = db.list_auto_schedule_runs(schedule_id)
            for r in existing:
                if r.get("status") in ("running", "pending", "resumed"):
                    return {"schedule_id": schedule_id,
                            "workflow_id": workflow_id,
                            "history_id": r.get("id"),
                            "run_id": r.get("run_id"),
                            "status": "skipped",
                            "error": "duplicate run prevented",
                            "output": {},
                            "next_run": None}
        except Exception:
            pass

    if history_id is None:
        history_id = db.create_auto_schedule_run(schedule_id, workflow_id,
                                                 "running")
    else:
        # Reuse the existing (interrupted) history row.
        try:
            db.finish_auto_schedule_run(history_id, "running", output={})
        except Exception:
            pass
    status = "failed"
    output: dict = {}
    error = ""
    run_id: int | None = None
    attempts: list[dict] = []
    workflow = None
    try:
        workflow = db.get_auto_workflow(workflow_id)
        if workflow is None:
            raise ValueError(f"workflow {workflow_id} not found")
    except Exception as exc:
        status = "failed"
        error = str(exc)
        output = {"error": error}
        attempts.append({
            "attempt": 1,
            "status": status,
            "error": error,
            "run_id": None,
            "started_at": started_at,
            "finished_at": _now(),
        })
    else:
        from ..ops.automation import AutomationEngine
        import time as _time

        engine = AutomationEngine.for_program(
            db, int(workflow["program_id"]), cfg or {})
        prev_run_id = resume_from_run_id
        total_attempts = max(1, int(max_retries or 0) + 1)
        for attempt in range(1, total_attempts + 1):
            attempt_started = _now()
            try:
                output = engine.run(workflow_id, resume=(attempt > 1 or resume),
                                   resume_from_run_id=prev_run_id if attempt > 1 else resume_from_run_id)
                run_id = output.get("run_id")
                status = "done" if output.get("status") == "done" else "failed"
                if status == "failed":
                    error = output.get("error") or "workflow run failed"
                else:
                    error = ""
            except Exception as exc:
                status = "failed"
                error = str(exc)
                output = {"error": error}
            attempts.append({
                "attempt": attempt,
                "status": status,
                "error": error,
                "run_id": run_id,
                "started_at": attempt_started,
                "finished_at": _now(),
            })
            if status == "done":
                break
            if attempt < total_attempts:
                # backoff
                delay = float(retry_backoff or 0) * (2 ** (attempt - 1))
                if delay > 0:
                    _time.sleep(delay)
                prev_run_id = run_id
        # clear failure reason on success
        if status == "done":
            error = ""

    # Keep attempt history separate from completed runs: store attempts in output.
    if isinstance(output, dict):
        output = dict(output)
        output["attempts"] = attempts
        if error:
            output["failure_reason"] = error

    db.finish_auto_schedule_run(history_id, status, output=output,
                                error=error, run_id=run_id)

    # Optional notification on final failure.
    if status == "failed" and notify:
        try:
            _notify_failure(db, schedule_id, workflow_id, error, attempts)
        except Exception:
            pass

    nxt = _next_iso(cron, started_at, next_run_fn)
    if nxt is None:
        db.update_auto_schedule(schedule_id, enabled=False,
                                clear_next_run=True)
    else:
        db.mark_auto_schedule_run(schedule_id, nxt)
    return {"schedule_id": schedule_id, "workflow_id": workflow_id,
            "history_id": history_id, "run_id": run_id, "status": status,
            "error": error, "output": output, "next_run": nxt}


def run_due_auto_schedules(db, *, cfg: dict | None = None,
                           now_iso: str | None = None,
                           next_run_fn=default_next_run) -> list[dict]:
    """Run every due automation schedule once."""
    now = None
    if now_iso:
        try:
            now = datetime.fromisoformat(now_iso.replace("Z", "+00:00"))
        except ValueError:
            now = None
    out: list[dict] = []
    for sch in db.due_auto_schedules(now_iso):
        out.append(run_auto_schedule(
            db, sch, cfg=cfg, now=now, next_run_fn=next_run_fn))
    return out


class AutoScheduleDaemon:
    """Background loop that wakes periodically and runs due schedules."""

    def __init__(self, db, cfg_getter=None, interval: float = 60.0,
                 next_run_fn=default_next_run) -> None:
        self.db = db
        self.cfg_getter = cfg_getter
        self.interval = max(0.05, float(interval))
        self.next_run_fn = next_run_fn
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    async def run_once(self) -> list[dict]:
        cfg = self.cfg_getter() if callable(self.cfg_getter) else None
        if not isinstance(cfg, dict):
            cfg = {}
        return await asyncio.to_thread(
            run_due_auto_schedules, self.db, cfg=cfg,
            next_run_fn=self.next_run_fn)

    async def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("automation schedule loop failed")
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval)
            except TimeoutError:
                continue


__all__ = [
    "AutoScheduleDaemon",
    "run_auto_schedule",
    "run_due_auto_schedules",
]
