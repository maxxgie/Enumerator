import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.ops.automation import AutomationEngine, validate_definition


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/auto.db")
    pid = db.create_program("p")
    return db, pid


def test_schema_version_is_28():
    assert SCHEMA_VERSION == "35"


def test_validate_linear():
    order, errors = validate_definition({"steps": ["recon", "assets", "report"]})
    assert order == ["recon", "assets", "report"] and not errors


def test_validate_unknown_and_cycle():
    _, errors = validate_definition({"steps": ["recon", "bogus"]})
    assert any("unknown step" in e for e in errors)
    _, errors2 = validate_definition({"steps": [
        {"name": "recon", "depends_on": ["report"]},
        {"name": "report", "depends_on": ["recon"]}]})
    assert any("cycle" in e or "not a DAG" in e for e in errors2)


def test_validate_dependency_order():
    order, errors = validate_definition({"steps": [
        {"name": "report", "depends_on": ["assets"]},
        {"name": "assets", "depends_on": ["recon"]},
        {"name": "recon"}]})
    assert not errors and order.index("recon") < order.index("assets") \
        < order.index("report")


def test_create_and_run():
    db, pid = _db()
    engine = AutomationEngine.for_program(db, pid, {"workflow": {"retry": 1}})
    wf = engine.create_workflow("basic", {"steps": ["recon", "assets"]})
    assert wf["id"]
    out = engine.run(wf["id"], resume=False)
    assert out["status"] == "done"
    assert out["stats"]["steps"]["recon"]["status"] == "done"
    logs = engine.logs(out["run_id"])
    assert {l["step"] for l in logs} == {"recon", "assets"}
    db.close()


def test_resume_skips_done():
    db, pid = _db()
    engine = AutomationEngine.for_program(db, pid, {"workflow": {"retry": 0}})
    wf = engine.create_workflow("r", {"steps": ["recon", "assets"]})
    engine.run(wf["id"], resume=False)
    out2 = engine.run(wf["id"], resume=True)
    assert out2["stats"]["steps"]["recon"]["status"] == "skipped"
    db.close()


def test_report_step_generates_artifacts():
    db, pid = _db()
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    db.record_finding(sid, {"subdomain": "a.example.com",
                            "status": "vulnerable", "class": "xss",
                            "severity": "high"}, program_id=pid)
    engine = AutomationEngine.for_program(
        db, pid, {"workflow": {}, "report": {"dir": tempfile.mkdtemp()}})
    wf = engine.create_workflow("rep", {"steps": ["report"]})
    out = engine.run(wf["id"], resume=False)
    assert out["stats"]["steps"]["report"]["output"]["reports"] == 1
    db.close()


def test_schedule():
    db, pid = _db()
    engine = AutomationEngine.for_program(db, pid)
    wf = engine.create_workflow("s", {"steps": ["recon"]})
    sch = engine.schedule(wf["id"], "0 * * * *", True)
    assert sch["cron"] == "0 * * * *"
    assert engine.list_schedules(wf["id"])
    db.close()


def test_api_automation():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("au", "au@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "au")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "POST", "/api/automation", {"X-API-Key": key},
        {"program_id": pid, "name": "api-wf", "steps": ["recon"]})
    assert status == 201 and body["run"]["status"] == "done"
    status, body = api.handle(
        "GET", f"/api/automation?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["workflows"]
    db.close()