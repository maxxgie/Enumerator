import asyncio
import os
import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.vuln.business_logic import BusinessLogicEngine
from scanner.platform.vuln.csrf import CsrfEngine, samesite_posture


def _db():
    db = Database(tempfile.mkdtemp() + "/phase2.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    return db, pid


def test_samesite_posture_classification():
    out = samesite_posture([
        "session=abc; HttpOnly",
        "connect.sid=x; SameSite=None; Secure",
        "sid=y; SameSite=None",
        "prefs=z; SameSite=Lax",
    ])
    by_cookie = {r["cookie"]: r["verdict"] for r in out}
    assert by_cookie["session"] == "missing"
    assert by_cookie["connect.sid"] == "relies_on_token"
    assert by_cookie["sid"] == "weak"
    assert "prefs" not in by_cookie


def test_csrf_analyze_flags_tokenless_state_changing_endpoint():
    db, pid = _db()
    db.add_api_endpoint(pid, "POST", "https://example.com/api/profile",
                        params=[{"name": "display_name", "location": "body"}],
                        source="crawl")
    db.add_api_endpoint(pid, "POST", "https://example.com/api/settings",
                        params=[{"name": "csrf_token", "location": "body"}],
                        source="crawl")
    engine = CsrfEngine.for_program(db, pid, {"egress_guard": False})
    out = engine.analyze(promote=True)
    by_url = {r["target"]["url"]: r["status"] for r in out["results"]}
    assert by_url["https://example.com/api/profile"] == "candidate"
    assert by_url["https://example.com/api/settings"] == "negative"
    assert out["findings"]
    db.close()


def test_csrf_probe_requires_optin_and_confirms_via_readback():
    db, pid = _db()
    store = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            store.update(dict(request.content and
                              __import__("urllib.parse", fromlist=["parse_qs"])
                              .parse_qs(request.content.decode())))
            return httpx.Response(200, text="ok")
        flat = str(store)
        return httpx.Response(200, text=flat)

    engine = CsrfEngine.for_program(
        db, pid, {"egress_guard": False, "csrf": {"state_changing": True}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.probe_exploit(
        "https://example.com/form", "https://example.com/form",
        authorized=True))
    assert out["status"] == "candidate"
    assert out["persisted"] is True
    assert out.get("finding")
    db.close()


def test_business_logic_readback_oracle():
    db, pid = _db()
    state = {"price": 10}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            body = request.content.decode()
            if '"price": 0' in body or '"price":0' in body:
                state["price"] = 0
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"price": state["price"]})

    engine = BusinessLogicEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    scenario = {
        "name": "price-readback",
        "steps": [{"method": "POST", "url": "https://example.com/cart",
                   "body": {"price": 10}}],
        "tamper": {"step": 0, "param": "price", "value": 0, "in": "body"},
        "assertion": {"field": "price", "op": "eq", "value": 10},
        "readback": [{"method": "GET", "url": "https://example.com/cart"}],
    }
    out = asyncio.run(engine.run(scenario, authorized=True))
    assert out["status"] == "candidate"
    assert out["readback"] is True
    assert out["evidence"]["tampered_readback"]
    db.close()


def test_mass_assignment_persists_on_readback():
    db, pid = _db()
    state = {"name": "u", "role": "user"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=dict(state))
        import json as _json
        state.update(_json.loads(request.content or b"{}"))
        return httpx.Response(200, json=dict(state))

    engine = BusinessLogicEngine.for_program(
        db, pid, {"egress_guard": False,
                  "business_logic": {"state_changing": True}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.run_mass_assignment(
        "https://example.com/api/me", {"name": "u"},
        fields={"role": "admin"}, authorized=True))
    assert out["status"] == "candidate"
    assert out["persisted_fields"] == ["role"]
    db.close()


def test_mass_assignment_blocked_without_optin():
    db, pid = _db()
    engine = BusinessLogicEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    out = asyncio.run(engine.run_mass_assignment(
        "https://example.com/api/me", authorized=True))
    assert out["status"] == "skipped"
    db.close()


def test_race_double_apply_candidate():
    db, pid = _db()
    state = {"applied": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=dict(state))
        state["applied"] += 1
        return httpx.Response(200, json={"ok": True})

    engine = BusinessLogicEngine.for_program(
        db, pid, {"egress_guard": False,
                  "business_logic": {"state_changing": True}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.run_race(
        "https://example.com/redeem", {"coupon": "X"}, n=5, authorized=True,
        readback={"url": "https://example.com/redeem", "field": "applied"}))
    assert out["status"] == "candidate"
    assert out["successes"] == 5
    db.close()
