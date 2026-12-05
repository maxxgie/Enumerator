import asyncio
import os
import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.vuln.business_logic import BusinessLogicEngine
from scanner.platform.vuln.cloud_storage import CloudStorageEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/logic.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    return db, pid


def test_cloud_public_listing_candidate_with_negative_control():
    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "amazonaws.com")
    db.record_intel(pid, "https://bucket.s3.amazonaws.com", kind="asset")

    def handler(request):
        if "__nonexistent__" in str(request.url):
            return httpx.Response(404)
        return httpx.Response(200, text="<ListBucketResult><Contents/></ListBucketResult>")

    engine = CloudStorageEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.run(limit=10, record=False))
    assert out["exposures"] == 1
    res = out["results"][0]
    assert res["exposure"] == "public_listing"
    assert res["differential"] is True
    assert res["negative_control"] is True
    db.close()


def test_cloud_metadata_host_blocked():
    db, pid = _db()
    engine = CloudStorageEngine.for_program(db, pid, {"egress_guard": True})
    out = asyncio.run(engine.check({"url": "http://169.254.169.254/latest/meta-data"}))
    assert out["status"] == "needs_manual"
    db.close()


def test_business_logic_price_tamper_candidate():
    db, pid = _db()

    def handler(request):
        if request.url.params.get("price") == "0":
            return httpx.Response(200, json={"total": 0})
        return httpx.Response(200, json={"total": 10})

    engine = BusinessLogicEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    scenario = {
        "name": "price-tamper",
        "steps": [{"method": "GET", "url": "https://example.com/cart"}],
        "tamper": {"step": 0, "param": "price", "value": "0", "in": "query"},
        "assertion": {"field": "total", "op": "gt", "value": 0},
    }
    out = asyncio.run(engine.run(scenario, authorized=True))
    assert out["status"] == "candidate"
    assert out["negative_control"] is True
    assert out["tampered_assert"] is False
    assert out.get("candidate_id")
    db.close()


def test_business_logic_state_changing_blocked_without_optin():
    db, pid = _db()
    engine = BusinessLogicEngine.for_program(db, pid, {"egress_guard": False})
    scenario = {
        "name": "coupon",
        "steps": [{"method": "POST", "url": "https://example.com/apply"}],
        "tamper": {"step": 0, "param": "coupon", "value": "FREE"},
        "assertion": {"field": "total", "op": "eq", "value": 0},
    }
    out = asyncio.run(engine.run(scenario, authorized=False))
    assert out["status"] == "skipped"
    assert "opt-in" in out["reason"]
    db.close()


def test_business_logic_missing_assertion_skipped():
    db, pid = _db()
    engine = BusinessLogicEngine.for_program(db, pid, {"egress_guard": False})
    out = asyncio.run(engine.run({"name": "x", "steps": []}))
    assert out["status"] == "skipped"
    db.close()