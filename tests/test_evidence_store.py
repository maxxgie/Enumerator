import base64
import json
import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.evidence import EvidenceStore, redact


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/evidence.db")
    pid = db.create_program("p")
    return db, pid


def test_schema_version_is_24():
    assert SCHEMA_VERSION == "32"


def test_add_hashes_and_encrypts():
    db, pid = _db()
    store = EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": True,
                               "dir": tempfile.mkdtemp()}})
    row = store.add("request", data=b"GET / HTTP/1.1\r\nCookie: sid=abc\r\n",
                    tags=["recon"])
    assert row["sha256"] and row["size"] > 0 and row["encrypted"] is True
    assert "recon" in row["tags"]
    db.close()


def test_hash_chain_links():
    db, pid = _db()
    store = EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": False,
                               "dir": tempfile.mkdtemp()}})
    a = store.add("log", data=b"first")
    b = store.add("log", data=b"second")
    chain = db.list_evidence_chain()
    assert len(chain) == 2
    assert chain[0]["prev_hash"] == ""
    assert chain[1]["prev_hash"] == chain[0]["hash"]
    assert chain[1]["evidence_id"] == b["id"]
    assert a["id"] != b["id"]
    db.close()


def test_verify_detects_tampering():
    db, pid = _db()
    store = EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": False,
                               "dir": tempfile.mkdtemp()}})
    row = store.add("proof", data=b"original")
    out = store.verify()
    assert out["chain_ok"] is True
    assert out["evidence"][0]["state"] == "ok"
    with open(row["path"], "wb") as fh:
        fh.write(b"tampered")
    out2 = store.verify(row["id"])
    assert out2["evidence"][0]["state"] == "mismatch"
    db.close()


def test_redaction():
    text = "Authorization: Bearer secret123\nSet-Cookie: sid=xyz\nkeep=1"
    out = redact(text)
    assert "secret123" not in out and "xyz" not in out
    assert "<redacted>" in out and "keep=1" in out


def test_export_bundle_and_redaction():
    db, pid = _db()
    store = EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": False,
                               "dir": tempfile.mkdtemp()}})
    store.add("request", data=b"GET / HTTP/1.1\r\nCookie: sid=abc123\r\n")
    out_dir = tempfile.mkdtemp()
    out = store.export(out_dir)
    assert out["count"] == 1
    manifest = json.loads(open(out["manifest"], encoding="utf-8").read())
    assert manifest["evidence"][0]["redacted"]
    red = open(out_dir + "/files/1.redacted.txt", encoding="utf-8").read()
    assert "abc123" not in red and "<redacted>" in red
    db.close()


def test_finding_evidence_roundtrip():
    db, pid = _db()
    sid = db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    fid = db.record_finding(sid, {"subdomain": "a.example.com",
                                  "status": "vulnerable"}, program_id=pid)
    store = EvidenceStore.for_program(
        db, pid, {"evidence": {"encrypt": True,
                               "dir": tempfile.mkdtemp()}})
    row = store.add("screenshot", data=b"\x89PNG\r\n", finding_id=fid)
    links = db.list_evidence_links(fid)
    assert links and links[0]["evidence_id"] == row["id"]
    listed = store.list(finding_id=fid)
    assert listed and listed[0]["id"] == row["id"]
    db.close()


def test_api_evidence(tmp_path, monkeypatch):
    # isolate the default relative "reports/evidence" dir from other tests
    monkeypatch.chdir(tmp_path)
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("ev", "ev@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "ev")).scalar_one()
    api = API(db, auth)
    status, body = api.handle("GET", f"/api/evidence?program_id={pid}",
                              {"X-API-Key": key}, None)
    assert status == 200 and body["evidence"] == []
    status, body = api.handle(
        "POST", "/api/evidence", {"X-API-Key": key},
        {"program_id": pid, "kind": "note",
         "content_b64": base64.b64encode(b"hello").decode()})
    assert status == 201 and body["evidence"]["kind"] == "note"
    db.close()