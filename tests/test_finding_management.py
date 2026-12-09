import json
import os
import tempfile

import pytest

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.risk.cvss import cwe_severity, derive_severity, score_vector
from scanner.risk.findings import FindingWorkflow, WorkflowError


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/findings.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _scan(db, pid):
    return db.record_scan(0, {"total": 1, "confirmed": 1}, "2026-01-01T00:00:00Z",
                          program_id=pid)


def _finding(db, pid, **over):
    sid = _scan(db, pid)
    f = {"subdomain": "app.example.com", "status": "vulnerable",
         "risk": {"severity": "medium"}, "title": "XSS", "class": "xss",
         "cwe": "CWE-79"}
    f.update(over)
    return db.record_finding(sid, f, program_id=pid)


def test_schema_version_is_23():
    assert SCHEMA_VERSION == "35"


def test_cvss31_known_vector():
    out = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert out["score"] == 9.8 and out["severity"] == "critical"


def test_cvss40_approximation():
    out = score_vector(
        "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert out["version"] == "4.0" and out["approximate"] is True
    assert 0.0 <= out["score"] <= 10.0 and out["severity"] == "critical"


def test_cwe_severity_mapping():
    assert cwe_severity("CWE-89") == "critical"
    assert cwe_severity("CWE-79") == "high"
    assert derive_severity(cwe="CWE-352")["severity"] == "medium"


def test_lifecycle_transitions_and_illegal_rejected():
    db, pid = _db()
    fid = _finding(db, pid)
    wf = FindingWorkflow(db)
    assert wf.get(fid)["workflow_status"] == "new"
    with pytest.raises(WorkflowError):
        wf.transition(fid, "confirmed")  # illegal: new -> confirmed
    wf.transition(fid, "reviewing")
    wf.transition(fid, "confirmed")
    wf.transition(fid, "assigned")
    assert wf.get(fid)["workflow_status"] == "assigned"
    db.close()


def test_cvss_and_cwe_update_severity():
    db, pid = _db()
    fid = _finding(db, pid, risk={"severity": "low"})
    wf = FindingWorkflow(db)
    wf.set_cvss(fid, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    row = wf.get(fid)
    assert row["severity"] == "critical"
    assert json.loads(row["cvss"])["score"] == 9.8
    db.close()


def test_dedupe_sets_duplicate_of():
    db, pid = _db()
    a = _finding(db, pid)
    b = _finding(db, pid)
    wf = FindingWorkflow(db)
    wf.dedupe(b, a)
    assert wf.get(b)["duplicate_of"] == a
    with pytest.raises(WorkflowError):
        wf.dedupe(a, a)
    db.close()


def test_candidate_to_finding_lifecycle():
    db, pid = _db()
    cid = db.record_vuln_candidate(
        pid, "xss", location="https://app.example.com/x",
        rule="vuln.xss.candidate", confidence="medium", status="confirmed")
    wf = FindingWorkflow(db)
    finding = wf.promote_candidate(
        {"id": cid, "class": "xss", "location": "https://app.example.com/x",
         "confidence": "medium", "severity": "high"},
        program_id=pid, evidence_id="ev-123")
    fid = finding["id"]
    assert finding["status"] == "new"
    assert finding["class"] == "xss"
    ev = db.list_finding_evidence(fid)
    assert ev and ev[0]["evidence_id"] == "ev-123"
    events = db.list_finding_events(fid)
    assert any(e["event"] == "created" for e in events)
    db.close()


def test_api_findings_crud_and_transition():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("fm", "fm@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "fm")).scalar_one()
    api = API(db, auth)
    fid = _finding(db, pid)
    status, body = api.handle("GET", f"/api/findings/{fid}",
                              {"X-API-Key": key}, None)
    assert status == 200 and body["finding"]["id"] == fid
    status, body = api.handle(
        "POST", f"/api/findings/{fid}/transition", {"X-API-Key": key},
        {"target": "reviewing"})
    assert status == 200 and body["finding"]["workflow_status"] == "reviewing"
    status, body = api.handle(
        "POST", f"/api/findings/{fid}/transition", {"X-API-Key": key},
        {"target": "assigned"})  # illegal: reviewing -> assigned
    assert status == 400
    db.close()