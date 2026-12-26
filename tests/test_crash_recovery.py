"""Startup crash recovery marks interrupted runs failed."""

from __future__ import annotations

import json
import os
import tempfile
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import select

from scanner.core.db import Database, User
from scanner.platform.ops.automation import AutomationEngine
from scanner.core.db_models import (
    AutoWorkflowRun,
    AutoWorkflowStep,
    BrowserRun,
    BrowserSession,
    CrawlJob,
    TaskRun,
    Task,
)
from scanner.core.execution_store import ExecutionStore
from scanner.platform.api.api import create_app
from scanner.platform.auth.auth import Auth
from scanner.platform.infra.crash_recovery import (
    recover_interrupted_runs,
    resume_interrupted_workflows_enabled,
)


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/recover.db")
    pid = db.create_program("p")
    return db, pid


def test_recover_marks_interrupted_runs_failed() -> None:
    db, pid = _db()
    engine_wf = db.create_auto_workflow(pid, "wf", {"steps": ["recon"]})
    auto_run = db.create_auto_run(engine_wf, "running")
    db.add_auto_step(auto_run, "recon", "running", 1, {})
    db.add_auto_step(auto_run, "assets", "done", 1, {})

    sid = db.create_auto_schedule(engine_wf, "0 2 * * *", True,
                                  next_run="2000-01-01T00:00:00+00:00")
    hist = db.create_auto_schedule_run(sid, engine_wf, "running")
    sec = db.create_security_run("check", pid, "example.com", "example.com")
    store = ExecutionStore(db)
    ex = store.create_execution(pid, "example.com")
    node = store.add_node(ex["id"], node_key="n1", kind="recon")
    store.claim_node(node["id"], "worker")

    with db.session() as s:
        session = BrowserSession(program_id=pid)
        s.add(session)
        s.flush()
        s.add(BrowserRun(session_id=session.id, status="running"))
        s.add(CrawlJob(program_id=pid, seed="https://example.com",
                       status="running"))
        task = Task(name="gui.recon", queue="gui", payload="{}",
                    status="running")
        s.add(task)
        s.flush()
        s.add(TaskRun(task_id=task.id, worker="w1", status="started"))
        s.commit()

    out = recover_interrupted_runs(db)
    counts = out["counts"]
    assert counts["auto_workflow_runs"] == 1
    assert counts["auto_workflow_steps"] == 1
    assert counts["auto_schedule_runs"] == 1
    assert counts["security_check_runs"] == 1
    assert counts["browser_runs"] == 1
    assert counts["crawl_jobs"] == 1
    assert counts["executions"] == 1
    assert counts["execution_nodes"] == 1
    assert counts["task_runs"] == 2

    run = db.list_auto_runs(engine_wf)[0]
    assert run["status"] == "failed"
    assert "interrupted" in run["stats"]["error"]
    steps = db.list_auto_steps(auto_run)
    by_step = {s["step"]: s for s in steps}
    assert by_step["recon"]["status"] == "failed"
    assert "interrupted" in by_step["recon"]["output"]["error"]
    assert by_step["assets"]["status"] == "done"

    hist_rows = db.list_auto_schedule_runs(sid)
    assert hist_rows[0]["status"] == "failed"
    assert "interrupted" in hist_rows[0]["error"]
    assert hist_rows[0]["output"]["error"]

    sec_row = db.list_security_runs(pid)[0]
    assert sec_row["status"] == "failed"
    assert "interrupted" in sec_row["error"]

    ex_after = store.get_execution(ex["id"])
    assert ex_after["status"] == "failed"
    assert "interrupted" in ex_after["error"]
    nodes_after = store.list_nodes(ex["id"])
    assert nodes_after[0]["status"] == "failed"

    with db.session() as s:
        assert s.execute(select(BrowserRun)).scalars().first().status == "failed"
        assert s.execute(select(CrawlJob)).scalars().first().status == "failed"
        assert all(r.status == "failed" for r in
                   s.execute(select(TaskRun)).scalars().all())

    # Second run changes nothing.
    again = recover_interrupted_runs(db)
    assert again["recovered"] == 0
    db.close()


def test_resume_interrupted_workflow_from_last_completed_step() -> None:
    db, pid = _db()
    engine = AutomationEngine.for_program(
        db, pid, {"workflow": {"retry": 0}})
    wf = engine.create_workflow(
        "resume-wf", {"steps": ["recon", "assets", "crawl"]})
    old_id = db.create_auto_run(wf["id"], "running")
    db.add_auto_step(old_id, "recon", "done", 1, {"domains": 1})
    db.add_auto_step(old_id, "assets", "running", 1, {})

    # If recon is called again, the resumed run is not using the saved step.
    with patch.object(AutomationEngine, "_step_recon",
                      side_effect=AssertionError("recon must be skipped")):
        out = recover_interrupted_runs(db, resume_interrupted=True)

    assert out["counts"]["auto_workflow_runs_resumed"] == 1
    assert out["resumed_runs"][0]["run_id"] == old_id
    runs = db.list_auto_runs(wf["id"])
    assert len(runs) == 2
    new_run = next(r for r in runs if r["id"] != old_id)
    old_run = next(r for r in runs if r["id"] == old_id)
    assert new_run["status"] == "done"
    assert new_run["stats"]["resumed_from_run_id"] == old_id
    assert new_run["stats"]["steps"]["recon"]["status"] == "skipped"
    new_steps = {s["step"]: s for s in db.list_auto_steps(new_run["id"])}
    assert set(new_steps) == {"assets", "crawl"}
    assert all(s["status"] == "done" for s in new_steps.values())
    assert old_run["status"] == "resumed"
    assert old_run["stats"]["resumed_run_id"] == new_run["id"]
    old_steps = {s["step"]: s for s in db.list_auto_steps(old_id)}
    assert old_steps["recon"]["status"] == "done"
    assert old_steps["assets"]["status"] == "failed"
    db.close()


def test_resume_interrupted_env_flag(monkeypatch) -> None:
    monkeypatch.delenv("ENUMERATOR_RESUME_INTERRUPTED_WORKFLOWS",
                       raising=False)
    monkeypatch.delenv("SCANNER_RESUME_INTERRUPTED_WORKFLOWS",
                       raising=False)
    assert resume_interrupted_workflows_enabled() is False
    monkeypatch.setenv("ENUMERATOR_RESUME_INTERRUPTED_WORKFLOWS", "1")
    assert resume_interrupted_workflows_enabled() is True


def test_api_startup_resumes_when_option_enabled() -> None:
    db, pid = _db()
    auth = Auth(db)
    auth.create_user("res", "res@example.com", "Str0ng!Passw0rd",
                     role="admin")
    engine = AutomationEngine.for_program(
        db, pid, {"workflow": {"retry": 0}})
    wf = engine.create_workflow("api-resume", {"steps": ["recon", "assets"]})
    old_id = db.create_auto_run(wf["id"], "running")
    db.add_auto_step(old_id, "recon", "done", 1, {})
    db.add_auto_step(old_id, "assets", "running", 1, {})
    app = create_app(db, auth, resume_interrupted_workflows=True)
    with TestClient(app):
        pass
    runs = db.list_auto_runs(wf["id"])
    new_run = next(r for r in runs if r["id"] != old_id)
    assert new_run["status"] == "done"
    assert new_run["stats"]["steps"]["recon"]["status"] == "skipped"
    db.close()


def test_api_startup_recovers_interrupted_auto_run() -> None:
    db, pid = _db()
    auth = Auth(db)
    auth.create_user("rec", "rec@example.com", "Str0ng!Passw0rd",
                     role="admin")
    wf = db.create_auto_workflow(pid, "wf", {"steps": ["recon"]})
    run_id = db.create_auto_run(wf, "running")
    app = create_app(db, auth)
    with TestClient(app):
        pass
    rows = db.list_auto_runs(wf)
    row = next(r for r in rows if r["id"] == run_id)
    assert row["status"] == "failed"
    assert "interrupted" in row["stats"]["error"]
    db.close()
