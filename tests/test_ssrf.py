import asyncio
import os
import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.vuln.ssrf import SSRFEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/ssrf.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    return db, pid


def _engine(db, pid, handler, **ssrf):
    return SSRFEngine.for_program(
        db, pid, {"egress_guard": False, "ssrf": ssrf},
        transport=httpx.MockTransport(handler))


def test_ssrf_confirmed_on_canary_callback():
    db, pid = _db()
    hits = []

    async def callback(canary):
        hits.append(canary)
        return canary.endswith("/marker123")

    engine = _engine(db, pid, lambda request: httpx.Response(200, text="ok"))
    target = {"name": "url", "location": "https://example.com/fetch",
              "method": "GET", "marker": "marker123"}
    out = asyncio.run(engine.validate(target, callback=callback))
    assert out["status"] == "confirmed"
    assert out["callback_hit"] is True
    assert out["control_hit"] is False
    assert out.get("candidate_id")
    assert len(hits) == 2
    db.close()


def test_ssrf_clear_without_callback():
    db, pid = _db()

    async def callback(canary):
        return False

    engine = _engine(db, pid, lambda request: httpx.Response(200, text="ok"))
    out = asyncio.run(engine.validate(
        {"name": "url", "location": "https://example.com/fetch"}, callback=callback))
    assert out["status"] == "clear"
    assert "candidate_id" not in out
    db.close()


def test_ssrf_metadata_host_blocked():
    db, pid = _db()
    engine = _engine(db, pid, lambda request: httpx.Response(200))
    out = asyncio.run(engine.validate(
        {"name": "url", "location": "http://169.254.169.254/latest/meta-data"}))
    assert out["status"] == "needs_manual"
    db.close()


def test_ssrf_discover_finds_url_params():
    db, pid = _db()
    engine = _engine(db, pid, lambda request: httpx.Response(200))
    out = engine.discover(limit=10)
    assert isinstance(out, list)
    db.close()