import os
import tempfile

from cryptography.fernet import Fernet

from scanner.core.db import Database, ProgramStatusError
from scanner.core.scope import ProgramScope, ScopeError
from scanner.platform.api import API
from scanner.platform.auth import Auth


def _db():
    return Database(tempfile.mkdtemp() + "/t.db")


def test_program_crud_and_history():
    db = _db()
    pid = db.create_program("acme", "bugcrowd", "https://acme.example/")
    assert db.get_program(pid)["name"] == "acme"
    assert db.list_programs()[0]["id"] == pid
    db.update_program(pid, status="paused")
    assert db.get_program(pid)["status"] == "paused"
    assert any(h["event"] == "program_created" for h in db.list_history(pid))
    assert any(h["event"] == "program_updated" for h in db.list_history(pid))
    db.close()


def test_scope_deny_wins_and_cidr():
    db = _db()
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.add_scope_rule(pid, "deny", "domain", "bad.example.com")
    db.add_scope_rule(pid, "allow", "cidr", "10.0.0.0/8")
    db.add_scope_rule(pid, "deny", "cidr", "10.1.0.0/16")
    scope = ProgramScope.from_rules(db.list_scope_rules(pid))
    assert scope.is_in_scope("api.example.com")
    assert not scope.is_in_scope("bad.example.com")
    assert scope.is_in_scope("10.2.3.4")
    assert not scope.is_in_scope("10.1.2.3")
    try:
        scope.enforce("evil.com")
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_notes_and_members():
    db = _db()
    pid = db.create_program("p")
    db.add_user("u1", "u1@example.com", "researcher", "key1")
    uid = db.list_users()[0]["id"]
    db.add_program_member(pid, uid, "lead")
    assert db.list_program_members(pid)[0]["role"] == "lead"
    nid = db.add_note(pid, "note", ["recon"])
    assert db.list_notes(pid)[0]["id"] == nid
    assert db.list_notes(pid)[0]["tags"] == ["recon"]
    assert any(h["event"] == "note_added" for h in db.list_history(pid))
    db.close()


def test_program_scope_wildcard_and_api():
    scope = ProgramScope.from_rules([
        {"kind": "allow", "target_type": "wildcard", "value": "*.example.com"},
        {"kind": "allow", "target_type": "api", "value": "api.example.com/v1"},
    ])
    assert scope.is_in_scope("x.example.com")
    assert scope.is_in_scope("api.example.com/v1/users")
    assert not scope.is_in_scope("example.org")


def test_api_scope_method_and_path():
    scope = ProgramScope.from_rules([
        {"kind": "allow", "target_type": "api",
         "value": "GET /v1/users"},
    ])
    assert scope.is_in_scope("GET /v1/users/1")
    assert not scope.is_in_scope("POST /v1/users/1")
    assert not scope.is_in_scope("GET /v1/admin")


def test_status_gate_and_scope_versioning():
    db = _db()
    pid = db.create_program("p")
    rid = db.add_scope_rule(pid, "allow", "domain", "example.com")
    assert db.get_program(pid)["scope_version"] == 2
    db.set_program_status(pid, "closed")
    try:
        db.ensure_program_active(pid)
        raise AssertionError("expected ProgramStatusError")
    except ProgramStatusError:
        pass
    db.set_program_status(pid, "active")
    assert db.ensure_program_active(pid)["status"] == "active"
    assert db.remove_scope_rule(pid, rid)
    assert db.get_program(pid)["scope_version"] == 3
    assert any(h["event"] == "scope_removed" for h in db.list_history(pid))
    db.close()


def test_program_rbac_and_isolation():
    db = _db()
    pid = db.create_program("p")
    db.add_user("lead", "lead@example.com", "operator", "lead-key")
    db.add_user("res", "res@example.com", "viewer", "res-key")
    db.add_user("out", "out@example.com", "viewer", "out-key")
    users = {u["username"]: u["id"] for u in db.list_users()}
    db.add_program_member(pid, users["lead"], "lead")
    db.add_program_member(pid, users["res"], "researcher")
    api = API(db, Auth(db))
    lead = {"X-API-Key": "lead-key"}
    res = {"X-API-Key": "res-key"}
    out = {"X-API-Key": "out-key"}
    status, body = api.handle("GET", f"/api/programs/{pid}", lead, None)
    assert status == 200 and body["id"] == pid
    status, body = api.handle("GET", f"/api/programs/{pid}", res, None)
    assert status == 200
    status, body = api.handle("GET", f"/api/programs/{pid}", out, None)
    assert status == 403
    status, body = api.handle("GET", "/api/programs", out, None)
    assert status == 200 and body["programs"] == []
    status, body = api.handle("POST", f"/api/programs/{pid}/members", res,
                              {"user_id": users["out"], "role": "viewer"})
    assert status == 403
    status, body = api.handle("POST", f"/api/programs/{pid}/members", lead,
                              {"user_id": users["out"], "role": "viewer"})
    assert status == 201
    db.close()


def test_notes_encrypted_at_rest():
    db = _db()
    pid = db.create_program("p")
    key = Fernet.generate_key().decode()
    os.environ["SCANNER_ENCRYPTION_KEY"] = key
    try:
        nid = db.add_note(pid, "secret note", ["recon"])
        from sqlalchemy import select
        from scanner.core.db import ResearchNote
        with db.session() as s:
            row = s.get(ResearchNote, nid)
            assert row.body != "secret note"
        assert db.list_notes(pid)[0]["body"] == "secret note"
    finally:
        os.environ.pop("SCANNER_ENCRYPTION_KEY", None)
    db.close()


def test_program_id_propagates_to_scan_finding_evidence():
    db = _db()
    pid = db.create_program("p")
    domain_id = db.upsert_domain("example.com")
    scan_id = db.record_scan(domain_id, {"total": 1},
                             "2026-01-01T00:00:00+00:00", program_id=pid)
    finding_id = db.record_finding(scan_id, {
        "subdomain": "x.example.com", "status": "vulnerable",
        "matched_service": "test", "final_target": "x.example.com",
        "risk": {"severity": "high"},
    }, pid)
    evidence_id = db.add_evidence(finding_id, "poc.txt", "poc.txt", "deadbeef")
    assert db.list_scans(program_id=pid)[0]["id"] == scan_id
    assert db.list_findings(program_id=pid)[0]["program_id"] == pid
    assert db.list_evidence(finding_id)[0]["program_id"] == pid
    exported = db.export_program(pid)
    assert exported["program"]["id"] == pid
    assert exported["history"]
    db.close()


def test_fastapi_program_rbac():
    from fastapi.testclient import TestClient
    from scanner.platform.api import create_app

    db = _db()
    pid = db.create_program("p")
    db.add_user("lead", "lead@example.com", "operator", "lead-key")
    db.add_user("out", "out@example.com", "viewer", "out-key")
    users = {u["username"]: u["id"] for u in db.list_users()}
    db.add_program_member(pid, users["lead"], "lead")
    client = TestClient(create_app(db, Auth(db)))
    lead = {"X-API-Key": "lead-key"}
    out = {"X-API-Key": "out-key"}
    assert client.get(f"/api/programs/{pid}", headers=lead).status_code == 200
    assert client.get(f"/api/programs/{pid}", headers=out).status_code == 403
    assert client.get("/api/programs", headers=out).json()["programs"] == []
    assert client.post("/api/programs", headers=out,
                       json={"name": "x"}).status_code == 403
    db.close()