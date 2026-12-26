"""Startup crash recovery for runs left active by a previous crash.

SQLite/PostgreSQL rows in ``running`` or ``pending`` state cannot belong to
the new process. Startup calls :func:`recover_interrupted_runs` to mark those
records failed with an explicit error, so dashboards do not show ghost runs.
Durable tasks and jobs are handled separately by the GUI worker reclaim step,
which requeues them so they resume.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import select

from ...core.db_models import (
    AutoScheduleRun,
    AutoWorkflowRun,
    AutoWorkflowStep,
    BrowserRun,
    CrawlJob,
    Execution,
    ExecutionNode,
    SecurityCheckRun,
    Task,
    TaskRun,
)

INTERRUPTED_ERROR = "interrupted by process exit"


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


def recover_interrupted_runs(db, *, now: str | None = None,
                             error: str = INTERRUPTED_ERROR) -> dict:
    """Mark active in-flight runs failed. Returns per-table counts."""
    finished_at = now or _now()
    counts = {
        "auto_workflow_runs": 0,
        "auto_workflow_steps": 0,
        "auto_schedule_runs": 0,
        "security_check_runs": 0,
        "browser_runs": 0,
        "crawl_jobs": 0,
        "executions": 0,
        "execution_nodes": 0,
        "task_runs": 0,
    }
    with db.session() as s:
        # Automation workflow runs and their running steps.
        rows = s.execute(select(AutoWorkflowRun).where(
            AutoWorkflowRun.status.in_(("pending", "running")))).scalars().all()
        for row in rows:
            stats = _loads(row.stats)
            stats["error"] = error
            stats["interrupted"] = True
            row.status = "failed"
            row.finished_at = finished_at
            row.stats = _dumps(stats)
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

        # Scheduled automation history rows.
        rows = s.execute(select(AutoScheduleRun).where(
            AutoScheduleRun.status.in_(("pending", "running")))).scalars().all()
        for row in rows:
            output = _loads(row.output)
            output["error"] = error
            row.status = "failed"
            row.error = error
            row.output = _dumps(output)
            row.finished_at = finished_at
            counts["auto_schedule_runs"] += 1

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
    return {"recovered": sum(counts.values()), "counts": counts,
            "error": error}


__all__ = ["INTERRUPTED_ERROR", "recover_interrupted_runs"]
