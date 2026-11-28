import tempfile

from scanner.core.db import Database
from scanner.core.scope import ProgramScope, ScopeError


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