"""End-to-end fixture: one seeded vulnerable app exercising Phases 1-3.

App behavior (intentionally vulnerable, in-process via MockTransport):
- /api/orders/{id} returns any order to any authenticated user (IDOR)
- /api/admin/users returns 200 to low-privilege users (BFLA)
- /api/profile/update changes state with no CSRF token (CSRF, read-back)
- /api/fetch?url= performs a server-side fetch of the URL (blind SSRF -> OOB)
- /saml/acs accepts only the XSW1 wrapping shape (SAML signature wrapping)
"""
import asyncio
import base64
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request

import httpx

from scanner.core.db import Database
from scanner.platform.oob.engine import OOBManager
from scanner.platform.vuln.access_control import AccessTestingEngine
from scanner.platform.vuln.csrf import CsrfEngine
from scanner.platform.vuln.saml_oauth import SamlProbeEngine

LEGIT_SAML = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_resp1" Version="2.0">
<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://idp.example.test</saml:Issuer>
<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:Reference URI="#_legit1"><ds:DigestValue>abc</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>xyz</ds:SignatureValue></ds:Signature>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_legit1" Version="2.0">
<saml:Issuer>https://idp.example.test</saml:Issuer>
<saml:Subject><saml:NameID>victim@example.test</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="https://example.com/saml/acs" NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation></saml:Subject>
<saml:Conditions NotOnOrAfter="2099-01-01T00:00:00Z"><saml:AudienceRestriction><saml:Audience>https://example.com</saml:Audience></saml:AudienceRestriction></saml:Conditions>
</saml:Assertion>
</samlp:Response>"""


class SeededApp:
    def __init__(self):
        self.orders = {1: {"owner": "alice", "items": ["book"]},
                       2: {"owner": "bob", "items": ["pen"]}}
        self.profiles = {"alice": "Alice", "bob": "Bob", "admin": "Admin"}

    def _user(self, request) -> str:
        cookie = request.headers.get("cookie", "")
        m = re.search(r"sid=(\w+)", cookie)
        return m.group(1) if m else "anon"

    def handler(self, request: httpx.Request) -> httpx.Response:
        user = self._user(request)
        path = request.url.path
        m = re.fullmatch(r"/api/orders/(\d+)", path)
        if m and request.method == "GET":
            order = self.orders.get(int(m.group(1)))
            if order is None or user == "anon":
                return httpx.Response(404, json={"error": "not found"})
            # Intentionally vulnerable: no ownership check.
            return httpx.Response(200, json={"id": int(m.group(1)), **order})
        if path == "/api/admin/users" and request.method == "GET":
            if user == "anon":
                return httpx.Response(401, json={"error": "login required"})
            # Intentionally vulnerable: any authenticated user allowed.
            return httpx.Response(200, json={"users": ["alice", "bob", "admin"]})
        if path == "/profile" and request.method == "GET":
            name = self.profiles.get(user, "anon")
            # Intentionally vulnerable: form has no CSRF token; cookie has
            # no SameSite attribute (set at login below).
            return httpx.Response(200, text=(
                f"<h1>{name}</h1><form method='POST' "
                f"action='/api/profile/update'>"
                f"<input name='name' value='{name}'></form>"))
        if path == "/api/profile/update" and request.method == "POST":
            form = urllib.parse.parse_qs(request.content.decode())
            if "name" in form and user in self.profiles:
                self.profiles[user] = form["name"][0]
            return httpx.Response(302, headers={"location": "/profile"})
        if path == "/api/fetch" and request.method == "GET":
            target = request.url.params.get("url", "")
            if target:
                try:
                    with urllib.request.urlopen(target, timeout=3) as resp:
                        resp.read()
                except Exception:
                    return httpx.Response(502, json={"error": "fetch failed"})
            return httpx.Response(200, json={"fetched": True})
        if path == "/saml/acs" and request.method == "POST":
            form = urllib.parse.parse_qs(request.content.decode())
            raw = form.get("SAMLResponse", [""])[0]
            try:
                xml = base64.b64decode(raw).decode()
            except Exception:
                return httpx.Response(400, text="Invalid assertion")
            if ("<ds:Object>" in xml and 'ID="_attacker0"' in xml
                    and xml.index("<ds:Object>") < xml.index('ID="_legit1"')):
                return httpx.Response(302, headers={
                    "location": "/dashboard",
                    "set-cookie": "session=attacker; HttpOnly"})
            return httpx.Response(400, text="Invalid signature")
        return httpx.Response(404, json={"error": "not found"})


def _seed():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/integration.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    app = SeededApp()
    transport = httpx.MockTransport(app.handler)
    engine = AccessTestingEngine.for_program(
        db, pid, {"egress_guard": False,
                  "access": {"request_delay": 0, "max_profiles": 5}},
        transport=transport)
    engine.add_profile("alice", "user", "alice@example.test",
                       cookies={"sid": "alice"})
    engine.add_profile("bob", "user", "bob@example.test",
                       cookies={"sid": "bob"})
    engine.add_profile("admin", "admin", "admin@example.test",
                       cookies={"sid": "admin"})
    orders_ep = db.add_api_endpoint(
        pid, "GET", "https://example.com/api/orders/1",
        params=[], source="crawl")
    admin_ep = db.add_api_endpoint(
        pid, "GET", "https://example.com/api/admin/users",
        params=[], source="crawl")
    return db, pid, app, transport, engine, orders_ep, admin_ep


def test_cross_user_idor_detected():
    db, pid, app, transport, engine, orders_ep, admin_ep = _seed()
    try:
        out = asyncio.run(engine.run_tests(
            "idor", endpoint_ids=[orders_ep], authorized=True,
            profile_names=["alice", "bob", "admin"], limit=10))
        assert out["candidate"] >= 1, out
        promoted = engine.promote_candidates(limit=20)
        assert promoted["count"] >= 1
    finally:
        db.close()


def test_bfla_admin_function_reached_by_low_role():
    db, pid, app, transport, engine, orders_ep, admin_ep = _seed()
    try:
        out = asyncio.run(engine.run_tests(
            "vertical", endpoint_ids=[admin_ep], authorized=True,
            profile_names=["alice", "bob", "admin"], limit=10))
        assert out["candidate"] >= 1, out
    finally:
        db.close()


def test_csrf_tokenless_submission_confirmed_by_readback():
    db, pid, app, transport, engine, orders_ep, admin_ep = _seed()
    try:
        csrf = CsrfEngine.for_program(
            db, pid, {"csrf": {"state_changing": True}}, transport=transport)
        out = asyncio.run(csrf.probe_exploit(
            "https://example.com/profile",
            "https://example.com/api/profile/update",
            identity_name="alice", authorized=True, canary_field="name",
            readback_url="https://example.com/profile"))
        assert out["status"] == "candidate", out
        assert out["persisted"] is True
    finally:
        db.close()


def test_blind_ssrf_confirmed_by_oob_callback():
    db, pid, app, transport, engine, orders_ep, admin_ep = _seed()
    mgr = OOBManager(db, pid, "127.0.0.1")
    try:
        mgr.start_server(host="127.0.0.1", port=0, dns_port=0)
        payload = mgr.inject_payload(
            "https://example.com/api/fetch", "url", "ssrf", "CALLBACK")
        callback = (f"http://127.0.0.1:{mgr.server.port}"
                    f"/cb?id={payload.id}")
        with httpx.Client(transport=transport) as client:
            resp = client.get("https://example.com/api/fetch",
                              params={"url": callback})
        assert resp.status_code == 200
        time.sleep(0.3)
        out = mgr.promote_matches()
        assert out["count"] == 1, out
        findings = db.list_findings(pid)
        assert any("blind_ssrf" in str(f.get("vuln_class") or f.get("class") or "")
                   for f in findings), findings
    finally:
        mgr.stop_server()
        db.close()


def test_saml_xsw_accepted_by_seeded_acs():
    db, pid, app, transport, engine, orders_ep, admin_ep = _seed()
    try:
        saml = SamlProbeEngine.for_program(db, pid, {}, transport=transport)
        out = asyncio.run(saml.probe_variants(
            "https://example.com/saml/acs", LEGIT_SAML, authorized=True))
        names = {r["variant"] for r in out["candidates"]}
        assert names == {"xsw1_legit_in_object"}, out["results"]
        promoted = saml.promote_candidates(out)
        assert promoted["count"] == 1
    finally:
        db.close()
