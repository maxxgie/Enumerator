import os
import tempfile
from datetime import datetime, timedelta, timezone

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.core.config import load_config
from scanner.platform.quality import (
    RetentionEngine, SecurityQualityAudit)


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/quality.db")
    return db


def _old_scan(db, pid):
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    sid = db.record_scan(0, {"total": 1}, old, program_id=pid)
    db.record_finding(sid, {"subdomain": "old.example.com",
                            "status": "vulnerable", "class": "xss",
                            "risk": {"severity": "high"}}, program_id=pid)
    return sid


def test_schema_version_is_30():
    assert SCHEMA_VERSION == "32"


def test_quality_audit_runs():
    db = _db()
    pid = db.create_program("p")
    cfg = load_config("scanner/config.yaml")
    report = SecurityQualityAudit.for_program(db, pid, cfg).run()
    assert report["controls"]
    areas = {c["area"] for c in report["controls"]}
    assert {"auth", "crypto", "audit", "scope", "rate", "input",
            "errors", "retention", "supply_chain"}.issubset(areas)
    assert isinstance(report["ok"], bool)
    db.close()


def test_legal_hold_crud():
    db = _db()
    pid = db.create_program("p")
    hid = db.add_legal_hold(pid, "litigation")
    assert db.is_legal_hold(pid)
    assert db.held_program_ids() == [pid]
    assert db.list_legal_holds(pid)[0]["reason"] == "litigation"
    assert db.remove_legal_hold(hid)
    assert not db.is_legal_hold(pid)
    db.close()


def test_purge_skips_held_program():
    db = _db()
    held = db.create_program("held")
    free = db.create_program("free")
    _old_scan(db, held)
    _old_scan(db, free)
    db.add_legal_hold(held, "hold")
    result = RetentionEngine(db).purge(365, legal_hold=True)
    assert held in result["held_programs"]
    # held program's scan survives; free program's scan is purged
    assert db.list_scans(program_id=held)
    assert not db.list_scans(program_id=free)
    db.close()


def test_purge_without_hold_removes_all():
    db = _db()
    pid = db.create_program("p")
    _old_scan(db, pid)
    db.add_legal_hold(pid, "hold")
    result = RetentionEngine(db).purge(365, legal_hold=False)
    assert result["held_programs"] == []
    assert not db.list_scans(program_id=pid)
    db.close()


def test_api_quality_and_hold():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db = _db()
    pid = db.create_program("p")
    auth = Auth(db)
    auth.create_user("qu", "qu@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "qu")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/quality?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["controls"]
    status, body = api.handle(
        "POST", "/api/quality/hold", {"X-API-Key": key},
        {"program_id": pid, "reason": "api"})
    assert status == 201 and body["hold_id"]
    assert db.is_legal_hold(pid)
    db.close()