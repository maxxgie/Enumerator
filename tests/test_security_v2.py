"""Tests for Security Checks V2."""

import tempfile

import httpx

from scanner.core.db import Database
from scanner.security import SecurityEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/sec.db")
    pid = db.create_program("p")
    db.upsert_target(pid, "app.example.com", "subdomain")
    return db, pid


def _transport():
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(200, text=(
                '<input type="password" name="pw"><script>var t="eyJabc.def.ghi";</script>'),
                headers={"server": "nginx/1.2", "content-security-policy": "default-src * 'unsafe-inline'"})
        return httpx.Response(404, text="not found")
    return httpx.MockTransport(handler)


def test_security_engine_persists_evidence_and_findings():
    db, pid = _db()
    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    out = asyncio.run(engine.run(["auth", "headers", "csp"], transport=_transport()))
    assert {r["status"] for r in out} == {"completed"}
    runs = db.list_security_runs(pid, "example.com")
    assert len(runs) >= 3
    evidence = db.list_security_evidence()
    assert evidence and all(e["run_id"] for e in evidence)
    findings = db.list_security_findings()
    assert any(f["title"] == "Missing security headers" for f in findings)
    assert db.list_security_checks()
    db.close()


def test_security_engine_skip_completed_unless_forced():
    db, pid = _db()
    engine = SecurityEngine(db, pid, "example.com")
    import asyncio
    asyncio.run(engine.run(["headers"], transport=_transport()))
    second = asyncio.run(engine.run(["headers"], transport=_transport()))
    assert second[0]["status"] == "skipped"
    third = asyncio.run(engine.run(["headers"], transport=_transport(), force=True))
    assert third[0]["status"] == "completed"
    db.close()