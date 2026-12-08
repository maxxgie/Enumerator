import os
import tempfile

import pytest

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.vuln.validation import ValidationEngine
from scanner.platform.vuln.vuln_research import VulnResearchEngine

MARKER = "kiloTEST1234"
BASELINE = {"status": 200, "headers": {},
            "body": "<html><body>clean</body></html>", "body_size": 28}


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/validation.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _trigger_probes():
    return {
        "xss_ctx": {"status": 200, "headers": {},
                    "body": f"<html><body><b>{MARKER}</b></body></html>"},
        "negative_control": dict(BASELINE),
    }


def _make_candidate(db, pid, probes=None):
    engine = VulnResearchEngine.for_program(db, pid)
    out = engine.scan("xss", "https://example.com/login",
                      baseline=dict(BASELINE),
                      probes=probes or _trigger_probes(), marker=MARKER,
                      context="html")
    assert out["candidate_id"] is not None
    return out["candidate_id"]


def test_schema_version_is_22():
    assert SCHEMA_VERSION == "34"


def test_candidate_to_confirmed_integration():
    db, pid = _db()
    cid = _make_candidate(db, pid)
    engine = ValidationEngine.for_program(db, pid)
    res = engine.validate_candidate(cid, baseline=dict(BASELINE),
                                    probes=_trigger_probes(), marker=MARKER)
    assert res["status"] == "confirmed"
    assert res["reproduced"] is True
    assert res["confidence"] >= 60.0
    assert res["finding_id"] is not None
    links = db.list_finding_links(pid, candidate_id=cid)
    assert len(links) == 1 and links[0]["finding_id"] == res["finding_id"]
    runs = db.list_validation_runs(res["validation_id"])
    assert runs and runs[0]["request_hash"] and runs[0]["response_hash"]
    finding = db.get_finding(res["finding_id"])
    assert finding["status"] == "confirmed"
    assert db.get_vuln_candidate(pid, cid)["status"] == "confirmed"
    db.close()


def test_negative_control_blocks_promotion():
    db, pid = _db()
    cid = _make_candidate(db, pid)
    bad_probes = {
        "xss_ctx": {"status": 200, "headers": {},
                    "body": f"<b>{MARKER}</b>"},
        # negative control also reflects the marker -> false positive
        "negative_control": {"status": 200, "headers": {},
                             "body": f"<b>{MARKER}</b>"},
    }
    engine = ValidationEngine.for_program(db, pid)
    res = engine.validate_candidate(cid, baseline=dict(BASELINE),
                                    probes=bad_probes, marker=MARKER)
    assert res["status"] == "needs_manual"
    assert res["negative_triggered"] is True
    assert res["finding_id"] is None
    assert db.list_finding_links(pid, candidate_id=cid) == []
    db.close()


def test_confidence_below_threshold_stays_candidate():
    db, pid = _db()
    cid = _make_candidate(db, pid)
    engine = ValidationEngine.for_program(
        db, pid, {"validation": {"threshold": 100.0}})
    res = engine.validate_candidate(cid, baseline=dict(BASELINE),
                                    probes=_trigger_probes(), marker=MARKER)
    assert res["reproduced"] is True
    assert res["confidence"] < 100.0
    assert res["status"] == "candidate"
    assert res["finding_id"] is None
    db.close()


def test_duplicate_detection_is_idempotent():
    db, pid = _db()
    cid = _make_candidate(db, pid)
    engine = ValidationEngine.for_program(db, pid)
    first = engine.validate_candidate(cid, baseline=dict(BASELINE),
                                      probes=_trigger_probes(), marker=MARKER)
    second = engine.validate_candidate(cid, baseline=dict(BASELINE),
                                       probes=_trigger_probes(), marker=MARKER)
    assert first["status"] == "confirmed"
    assert second["duplicate"] is True
    assert second["validation_id"] == first["validation_id"]
    assert len(db.list_finding_links(pid, candidate_id=cid)) == 1
    db.close()


def test_scope_guard_blocks_out_of_scope_replay():
    db, pid = _db()
    cid = db.record_vuln_candidate(
        pid, "xss", location="https://evil.example.net/",
        rule="vuln.xss.candidate", confidence="low", status="candidate")
    engine = ValidationEngine.for_program(db, pid)
    with pytest.raises(ScopeError):
        engine.validate_candidate(cid, baseline=dict(BASELINE),
                                  probes=_trigger_probes(), marker=MARKER)
    db.close()


def test_validate_run_lists_runs():
    db, pid = _db()
    cid = _make_candidate(db, pid)
    engine = ValidationEngine.for_program(db, pid)
    engine.validate_candidate(cid, baseline=dict(BASELINE),
                              probes=_trigger_probes(), marker=MARKER)
    out = engine.validate_run()
    assert out["count"] == 1
    assert out["validations"][0]["runs"]
    db.close()


def test_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("val", "val@example.com", "Str0ng!Passw0rd",
                     role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "val")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/validate?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["validations"] == []
    cid = db.record_vuln_candidate(
        pid, "xss", location="https://evil.example.net/",
        rule="vuln.xss.candidate", confidence="low", status="candidate")
    status, body = api.handle(
        "POST", "/api/validate", {"X-API-Key": key},
        {"program_id": pid, "candidate_id": cid})
    assert status == 400
    db.close()