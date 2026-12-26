"""Automation schedule storage, runner, daemon, and GUI management tests."""

from __future__ import annotations

import asyncio
import os
import tempfile
from datetime import UTC, datetime, timedelta

from scanner.core.db import Database
from scanner.platform.infra.automation_scheduler import (
    AutoScheduleDaemon,
    run_auto_schedule,
    run_due_auto_schedules,
)
from scanner.platform.infra.scheduler import default_next_run
from scanner.platform.ops.automation import AutomationEngine


def _db_and_workflow():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/auto_sched.db")
    pid = db.create_program("p")
    engine = AutomationEngine.for_program(
        db, pid, {"workflow": {"retry": 0}})
    wf = engine.create_workflow("wf", {"steps": ["recon", "assets"]})
    return db, pid, wf["id"]


def _past() -> str:
    return (datetime.now(UTC) - timedelta(hours=1)).isoformat()


def test_cron_next_run_standard_and_every() -> None:
    after = datetime(2026, 1, 1, 1, 30, tzinfo=UTC)
    nxt = default_next_run("0 2 * * *", after)
    assert nxt == datetime(2026, 1, 1, 2, 0, tzinfo=UTC)
    assert default_next_run("every 15 m", after) == after + timedelta(minutes=15)
    assert default_next_run("bad cron", after) is None


def test_create_schedule_sets_next_run_and_management_methods() -> None:
    db, _pid, wid = _db_and_workflow()
    sid = db.create_auto_schedule(wid, "0 2 * * *", True)
    sch = db.get_auto_schedule(sid)
    assert sch is not None
    assert sch["next_run"] is not None
    assert sch["next_run"] > datetime.now(UTC).isoformat()

    updated = db.set_auto_schedule_enabled(sid, False)
    assert updated["enabled"] is False
    assert db.due_auto_schedules() == []
    updated = db.update_auto_schedule(sid, enabled=True, next_run=_past())
    assert updated["enabled"] is True
    due = db.due_auto_schedules()
    assert [d["id"] for d in due] == [sid]
    assert due[0]["workflow_name"] == "wf"
    assert db.delete_auto_schedule(sid) is True
    assert db.delete_auto_schedule(sid) is False
    assert db.get_auto_schedule(sid) is None
    db.close()


def test_run_due_executes_workflow_and_records_history() -> None:
    db, _pid, wid = _db_and_workflow()
    sid = db.create_auto_schedule(wid, "0 2 * * *", True,
                                  next_run=_past())
    out = run_due_auto_schedules(db)
    assert len(out) == 1
    item = out[0]
    assert item["schedule_id"] == sid
    assert item["status"] == "done"
    assert item["run_id"] is not None
    assert item["next_run"] is not None

    history = db.list_auto_schedule_runs(sid)
    assert len(history) == 1
    assert history[0]["status"] == "done"
    assert history[0]["output"]["stats"]["steps"]["recon"]["status"] == "done"
    assert history[0]["run_id"] == item["run_id"]

    # Next run is in the future, so a second pass does nothing.
    assert run_due_auto_schedules(db) == []
    sch = db.get_auto_schedule(sid)
    assert sch["enabled"] is True
    assert sch["next_run"] > datetime.now(UTC).isoformat()
    db.close()


def test_run_auto_schedule_records_failure() -> None:
    db, _pid, _wid = _db_and_workflow()
    sid = db.create_auto_schedule(99999, "0 2 * * *", True,
                                  next_run=_past())
    out = run_auto_schedule(db, sid)
    assert out["status"] == "failed"
    assert "workflow 99999 not found" in out["error"]
    history = db.list_auto_schedule_runs(sid)
    assert len(history) == 1
    assert history[0]["status"] == "failed"
    assert "not found" in history[0]["error"]
    # A recurring schedule advances even after a failure.
    assert db.get_auto_schedule(sid)["next_run"] > datetime.now(UTC).isoformat()
    db.close()


def test_background_daemon_runs_due_schedule() -> None:
    db, _pid, wid = _db_and_workflow()
    sid = db.create_auto_schedule(wid, "0 2 * * *", True,
                                  next_run=_past())

    async def scenario() -> None:
        daemon = AutoScheduleDaemon(db, interval=0.05)
        task = asyncio.create_task(daemon.run_forever())
        try:
            for _ in range(50):
                if db.list_auto_schedule_runs(sid):
                    break
                await asyncio.sleep(0.05)
        finally:
            daemon.stop()
            await task
        assert len(db.list_auto_schedule_runs(sid)) == 1
        assert db.get_auto_schedule(sid)["next_run"] > datetime.now(
            UTC).isoformat()

    asyncio.run(scenario())
    db.close()


def test_gui_automation_schedule_endpoints() -> None:
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(
            "settings:\n"
            f"  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n"
            f"  report_dir: {os.path.join(tmp, 'reports')}\n"
        )
    from fastapi.testclient import TestClient

    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        setup = client.post("/api/gui/setup", json={
            "username": "sched-admin",
            "email": "sched@example.com",
            "password": "Str0ng!Passw0rd",
        })
        assert setup.status_code == 200, setup.text
        db = app.state.database
        pid = db.create_program("p")
        wid = db.create_auto_workflow(
            pid, "gui-wf", {"steps": ["recon"]})

        resp = client.post("/api/gui/automation/schedules", json={
            "workflow_id": wid, "cron": "0 2 * * *"})
        body = resp.json()
        assert body["status"] == "ok", body
        sid = body["schedule"]["id"]
        assert body["schedule"]["next_run"] is not None
        assert body["schedule"]["workflow_name"] == "gui-wf"

        listed = client.get("/api/gui/automation/schedules").json()
        assert [s["id"] for s in listed["schedules"]] == [sid]

        bad = client.post("/api/gui/automation/schedules", json={
            "workflow_id": wid, "cron": "bad cron"}).json()
        assert bad["status"] == "error"

        disabled = client.patch(
            f"/api/gui/automation/schedules/{sid}",
            json={"enabled": False}).json()
        assert disabled["schedule"]["enabled"] is False
        enabled = client.post(
            f"/api/gui/automation/schedules/{sid}/enable").json()
        assert enabled["schedule"]["enabled"] is True

        ran = client.post(
            f"/api/gui/automation/schedules/{sid}/run", json={}).json()
        assert ran["status"] == "ok", ran
        assert ran["run"]["status"] == "done"
        runs = client.get(
            f"/api/gui/automation/schedules/{sid}/runs").json()
        assert runs["status"] == "ok"
        assert len(runs["runs"]) == 1
        assert runs["runs"][0]["status"] == "done"
        assert runs["runs"][0]["output"]["stats"]["steps"]["recon"][
            "status"] == "done"

        deleted = client.delete(
            f"/api/gui/automation/schedules/{sid}").json()
        assert deleted["status"] == "ok"
        listed = client.get("/api/gui/automation/schedules").json()
        assert listed["schedules"] == []
