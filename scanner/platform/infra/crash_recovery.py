"""Startup crash recovery for runs left active by a previous crash.

SQLite/PostgreSQL rows in ``running`` or ``pending`` state cannot belong to
the new process. Startup calls :func:`recover_interrupted_runs` to mark those
records failed with an explicit error, so dashboards do not show ghost runs.
With ``resume_interrupted=True`` (or the opt-in
``ENUMERATOR_RESUME_INTERRUPTED_WORKFLOWS=1`` environment variable), active
automation workflow runs are resumed from their last completed step through
``AutomationEngine.run(resume_from_run_id=...)`` instead. Durable tasks and
jobs are handled separately by the GUI worker reclaim step, which requeues
them so they resume.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime

from sqlalchemy import func, select

from ...core.db_models import (
    AutoScheduleRun,
    AutoWorkflowRun,
    AutoWorkflowStep,
    BrowserRun,
    CrawlJob,
    Execution,
    ExecutionEventRecord,
    ExecutionNode,
    SecurityCheckRun,
    Task,
    TaskRun,
)

INTERRUPTED_ERROR = "interrupted by process exit"
RESUME_ENV_VARS = (
    "ENUMERATOR_RESUME_INTERRUPTED_WORKFLOWS",
    "SCANNER_RESUME_INTERRUPTED_WORKFLOWS",
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _loads(raw: str | None) -> dict:
    try:
        value = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _dumps(value: dict) -> str:
    return json.dumps(value, default=str)


def resume_interrupted_workflows_enabled() -> bool:
    """True when startup resume is opted in through the environment."""
    for name in RESUME_ENV_VARS:
        raw = os.environ.get(name, "").strip().lower()
        if raw in ("1", "true", "yes", "on"):
            return True
    return False


def _set_auto_run(db, run_id: int, status: str, stats: dict,
                  finished_at: str) -> None:
    with db.session() as s:
        row = s.get(AutoWorkflowRun, int(run_id))
        if row is not None:
            row.status = status
            row.stats = _dumps(stats)
            row.finished_at = finished_at
            s.commit()


def recover_interrupted_runs(db, *, now: str | None = None,
                             error: str = INTERRUPTED_ERROR,
                             resume_interrupted: bool = False,
                             cfg: dict | None = None) -> dict:
    """Mark active in-flight runs failed, or resume active workflows.

    Returns per-table counts, including ``auto_workflow_runs_resumed`` and a
    ``resumed_runs`` list when resume mode is enabled.
    """
    finished_at = now or _now()
    counts = {
        "auto_workflow_runs": 0,
        "auto_workflow_runs_resumed": 0,
        "auto_workflow_steps": 0,
        "auto_schedule_runs": 0,
        "security_check_runs": 0,
        "browser_runs": 0,
        "crawl_jobs": 0,
        "executions": 0,
        "execution_nodes": 0,
        "execution_event_runs": 0,
        "task_runs": 0,
    }
    to_resume: list[dict] = []
    to_resume_schedules: list[dict] = []
    with db.session() as s:
        # Automation workflow runs and their running steps.
        rows = s.execute(select(AutoWorkflowRun).where(
            AutoWorkflowRun.status.in_(("pending", "running")))
            .order_by(AutoWorkflowRun.id)).scalars().all()
        for row in rows:
            stats = _loads(row.stats)
            stats["interrupted"] = True
            row.finished_at = finished_at
            counts["auto_workflow_runs"] += 1
            steps = s.execute(select(AutoWorkflowStep).where(
                AutoWorkflowStep.run_id == row.id,
                AutoWorkflowStep.status == "running")).scalars().all()
            for step in steps:
                output = _loads(step.output)
                output["error"] = error
                step.status = "failed"
                step.output = _dumps(output)
                counts["auto_workflow_steps"] += 1
            if resume_interrupted:
                stats["resumed"] = True
                row.status = "resumed"
                row.stats = _dumps(stats)
                to_resume.append({
                    "run_id": row.id,
                    "workflow_id": row.workflow_id,
                    "stats": stats,
                })
            else:
                stats["error"] = error
                row.status = "failed"
                row.stats = _dumps(stats)

        # Scheduled automation history rows.
        sched_rows = s.execute(select(AutoScheduleRun).where(
            AutoScheduleRun.status.in_(("pending", "running")))).scalars().all()
        to_resume_schedules: list[dict] = []
        for row in sched_rows:
            output = _loads(row.output)
            counts["auto_schedule_runs"] += 1
            if resume_interrupted:
                output["resumed"] = True
                row.status = "resumed"
                row.output = _dumps(output)
                row.finished_at = finished_at
                to_resume_schedules.append({
                    "history_id": row.id,
                    "schedule_id": row.schedule_id,
                    "workflow_id": row.workflow_id,
                    "run_id": row.run_id,
                })
            else:
                output["error"] = error
                row.status = "failed"
                row.error = error
                row.output = _dumps(output)
                row.finished_at = finished_at

        # Security check runs.
        rows = s.execute(select(SecurityCheckRun).where(
            SecurityCheckRun.status == "running")).scalars().all()
        for row in rows:
            row.status = "failed"
            row.error = error
            row.finished_at = finished_at
            counts["security_check_runs"] += 1

        # Browser runs.
        rows = s.execute(select(BrowserRun).where(
            BrowserRun.status == "running")).scalars().all()
        for row in rows:
            row.status = "failed"
            row.finished_at = finished_at
            counts["browser_runs"] += 1

        # Crawl jobs.
        rows = s.execute(select(CrawlJob).where(
            CrawlJob.status == "running")).scalars().all()
        for row in rows:
            row.status = "failed"
            row.finished_at = finished_at
            counts["crawl_jobs"] += 1

        # AEK executions and nodes.
        exec_rows = s.execute(select(Execution).where(
            Execution.status.in_(("pending", "running")))).scalars().all()
        exec_ids = set()
        for row in exec_rows:
            row.status = "failed"
            row.error = error
            row.finished_at = finished_at
            exec_ids.add(row.id)
            counts["executions"] += 1
        if exec_ids:
            node_rows = s.execute(select(ExecutionNode).where(
                ExecutionNode.execution_id.in_(exec_ids),
                ExecutionNode.status.in_(("pending", "ready", "running",
                                          "blocked")))).scalars().all()
            for node in node_rows:
                node.status = "failed"
                node.error = error
                node.finished_at = finished_at
                counts["execution_nodes"] += 1
                if node.task_id:
                    task = s.get(Task, node.task_id)
                    if task is not None and task.status in (
                            "queued", "running", "paused"):
                        task.status = "failed"
                        task.error = error
                        task.updated_at = finished_at

        # Stale task run history rows (tasks themselves are requeued).
        rows = s.execute(select(TaskRun).where(
            TaskRun.status.in_(("started", "running")))).scalars().all()
        for row in rows:
            row.status = "failed"
            row.error = error
            row.finished_at = finished_at
            counts["task_runs"] += 1

        s.commit()

    # Persisted buffered runs with no final event get a synthetic failed event
    # so replayed live panels show them as interrupted, not still running.
    with db.session() as s:
        latest_ids = s.execute(select(func.max(ExecutionEventRecord.id))
                               .group_by(ExecutionEventRecord.run_id)).scalars().all()
        if latest_ids:
            latest = s.execute(select(ExecutionEventRecord).where(
                ExecutionEventRecord.id.in_(latest_ids))).scalars().all()
            for record in latest:
                payload = _loads(record.data)
                if record.kind == "status" and payload.get("final") is True:
                    continue
                s.add(ExecutionEventRecord(
                    run_id=record.run_id,
                    engine_id=record.engine_id,
                    sequence=int(record.sequence) + 1,
                    kind="status",
                    timestamp=finished_at,
                    data=_dumps({
                        "lifecycle": "failed", "final": True,
                        "error": error, "interrupted": True,
                    }),
                ))
                counts["execution_event_runs"] += 1
            s.commit()

    resumed_runs: list[dict] = []
    if to_resume:
        from ..ops.automation import AutomationEngine

        for item in to_resume:
            old_id = int(item["run_id"])
            workflow_id = int(item["workflow_id"])
            stats = dict(item["stats"])
            wf = db.get_auto_workflow(workflow_id)
            if wf is None:
                stats["error"] = f"workflow {workflow_id} not found"
                _set_auto_run(db, old_id, "failed", stats, finished_at)
                resumed_runs.append({
                    "run_id": old_id, "workflow_id": workflow_id,
                    "status": "failed", "error": stats["error"],
                })
                continue
            try:
                engine = AutomationEngine.for_program(
                    db, int(wf["program_id"]), cfg or {})
                out = engine.run(workflow_id, resume=True,
                                 resume_from_run_id=old_id)
                new_run_id = out.get("run_id")
                stats["resumed_run_id"] = new_run_id
                stats["resume_status"] = out.get("status")
                _set_auto_run(db, old_id, "resumed", stats, finished_at)
                counts["auto_workflow_runs_resumed"] += 1
                resumed_runs.append({
                    "run_id": old_id, "workflow_id": workflow_id,
                    "new_run_id": new_run_id,
                    "status": out.get("status"),
                })
            except Exception as exc:  # noqa: BLE001
                stats["error"] = f"resume failed: {exc}"
                _set_auto_run(db, old_id, "failed", stats, finished_at)
                resumed_runs.append({
                    "run_id": old_id, "workflow_id": workflow_id,
                    "status": "failed", "error": str(exc),
                })

    # Resume interrupted automation schedule runs.
    resumed_schedules: list[dict] = []
    for item in to_resume_schedules:
        history_id = int(item["history_id"])
        schedule_id = int(item["schedule_id"])
        wf_id = int(item["workflow_id"])
        prior_run_id = item.get("run_id")
        try:
            from .automation_scheduler import run_auto_schedule
            out = run_auto_schedule(
                db, schedule_id, cfg=cfg, resume=True,
                resume_from_run_id=prior_run_id,
                history_id=history_id,
            )
            resumed_schedules.append({
                "history_id": history_id,
                "schedule_id": schedule_id,
                "status": out.get("status"),
                "run_id": out.get("run_id"),
            })
        except Exception as exc:  # noqa: BLE001
            resumed_schedules.append({
                "history_id": history_id,
                "schedule_id": schedule_id,
                "status": "failed",
                "error": str(exc),
            })

    return {"recovered": sum(
                value for key, value in counts.items()
                if key != "auto_workflow_runs_resumed"),
            "counts": counts, "error": error,
            "resumed_runs": resumed_runs}


__all__ = [
    "INTERRUPTED_ERROR",
    "recover_interrupted_runs",
    "resume_interrupted_workflows_enabled",
]
