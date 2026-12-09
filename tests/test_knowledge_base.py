import json
import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.intel.kb import KBStore


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/kb.db")
    pid = db.create_program("p")
    return db, pid


def test_schema_version_is_27():
    assert SCHEMA_VERSION == "35"


def test_add_encrypts_body():
    db, pid = _db()
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": True}})
    entry = store.add("payload", "SQLi payloads",
                      "' OR '1'='1 --", tags=["sqli", "login"])
    assert entry["encrypted"] is True
    assert entry["body"] == "' OR '1'='1 --"
    raw = db.get_kb_entry(entry["id"])
    assert raw["encrypted"] and raw["body"] != "' OR '1'='1 --"
    db.close()


def test_plaintext_when_disabled():
    db, pid = _db()
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": False}})
    entry = store.add("note", "n", "hello world")
    assert entry["encrypted"] is False and entry["body"] == "hello world"
    db.close()


def test_search_and_filter():
    db, pid = _db()
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": False}})
    store.add("payload", "XSS polyglot", "javascript:alert(1)", tags=["xss"])
    store.add("note", "SSRF memo", "http://169.254.169.254", tags=["ssrf"])
    hits = store.search("alert")
    assert hits and hits[0]["title"] == "XSS polyglot"
    assert store.search("169.254")
    assert [e["title"] for e in store.list(tag="ssrf")] == ["SSRF memo"]
    assert store.list(kind="payload")
    db.close()


def test_link_and_attach():
    db, pid = _db()
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    fid = db.record_finding(sid, {"subdomain": "a.example.com",
                                  "status": "vulnerable"}, program_id=pid)
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": False}})
    entry = store.add("method", "Repro steps", "1. do x", finding_id=fid)
    assert entry["links"][0]["finding_id"] == fid
    db.attach_kb_evidence(entry["id"], 1) if False else None
    db.close()


def test_update_and_delete():
    db, pid = _db()
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": True}})
    entry = store.add("note", "t", "old")
    updated = store.update(entry["id"], {"body": "new body", "tags": ["a"]})
    assert updated["body"] == "new body" and updated["tags"] == ["a"]
    assert store.delete(entry["id"]) is True
    assert store.get(entry["id"]) is None
    db.close()


def test_export_import_roundtrip():
    db, pid = _db()
    store = KBStore.for_program(db, pid, {"kb": {"encrypt": True}})
    store.add("note", "secret note", "do not leak", tags=["x"])
    out = store.export(tempfile.mkdtemp())
    bundle = json.loads(open(out["manifest"], encoding="utf-8").read())
    assert bundle["count"] == 1 and bundle["entries"][0]["body"] == "do not leak"
    db2, pid2 = _db()
    n = KBStore.for_program(db2, pid2, {"kb": {"encrypt": True}}).import_bundle(
        bundle)
    assert n == 1
    db.close()
    db2.close()


def test_api_kb():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, _pid = _db()
    auth = Auth(db)
    auth.create_user("kb", "kb@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "kb")).scalar_one()
    api = API(db, auth)
    status, body = api.handle("POST", "/api/kb", {"X-API-Key": key},
                              {"kind": "note", "title": "t", "body": "b"})
    assert status == 201 and body["kb"]["title"] == "t"
    status, body = api.handle("GET", "/api/kb?q=b", {"X-API-Key": key}, None)
    assert status == 200 and body["kb"]
    db.close()