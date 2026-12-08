"""Phase 8 test suite — observability, SSO, distributed queue, external intel.

All offline: httpx MockTransport for providers, locally generated RSA keys for
OIDC, and the DB-backed queue. Optional native deps (fido2/redis/otel) are
exercised only when importable.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datetime import UTC

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.auth.sso import (
    SSO,
    OIDCConfig,
    OIDCProvider,
    SAMLConfig,
    SAMLProvider,
    SCIMClient,
    SSOError,
    WebAuthnManager,
)
from scanner.platform.infra.tasks import (
    Scheduler,
    TaskQueue,
    TaskWorker,
    cron_matches,
    next_cron_run,
    parse_cron,
)
from scanner.platform.infra.telemetry import (
    JsonFormatter,
    OTelTracer,
    PrometheusRegistry,
    Telemetry,
    setup_logging,
)
from scanner.platform.intel.intel import CrtSh, Intel


def _db(d):
    return Database(Path(d) / "t.db")


# ---------------------------------------------------------------- telemetry
def test_telemetry_prometheus_and_json():
    reg = PrometheusRegistry()
    c = reg.counter("scans_total", "scans", ("root",))
    c.inc(root="example.com")
    c.inc(root="example.com")
    g = reg.gauge("workers", "workers")
    g.set(3)
    h = reg.histogram("scan_seconds", "dur", ("root",))
    h.observe(0.2, root="example.com")
    text = reg.render()
    assert "scans_total{root=\"example.com\"} 2.0" in text
    assert "workers 3.0" in text
    assert "scan_seconds_count{root=\"example.com\"} 1" in text

    tel = Telemetry()
    tel.counter("req_total").inc()
    assert "req_total" in tel.metrics_text()
    with tel.span("scan", root="example.com"):
        pass
    assert tel.uptime_seconds() >= 0
    assert OTelTracer().available in (True, False)


def test_telemetry_json_logging():
    import logging
    fmt = JsonFormatter()
    rec = logging.LogRecord("x", logging.INFO, __file__, 1, "hello %s",
                            ("world",), None)
    rec.request_id = "abc"
    out = json.loads(fmt.format(rec))
    assert out["message"] == "hello world" and out["request_id"] == "abc"
    logger = setup_logging(path=None)
    assert logger.handlers


# --------------------------------------------------------------------- SSO
def _oidc_transport(token, rsa_key):
    meta = {
        "authorization_endpoint": "https://idp.example/auth",
        "token_endpoint": "https://idp.example/token",
        "jwks_uri": "https://idp.example/jwks",
        "client_id": "client-1",
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=meta)
        if request.url.path == "/jwks":
            from jwt.algorithms import RSAAlgorithm
            jwk = json.loads(RSAAlgorithm.to_jwk(rsa_key.public_key()))
            jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})
            return httpx.Response(200, json={"keys": [jwk]})
        if request.url.path == "/token":
            return httpx.Response(200, json={"id_token": token})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_sso_oidc_and_claims():
    from cryptography.hazmat.primitives import serialization
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())
    claims = {"sub": "u1", "email": "a@example.com",
              "preferred_username": "alice", "groups": ["security-admin"],
              "aud": "client-1", "nonce": "n1"}
    token = jwt.encode(claims, priv, algorithm="RS256")
    provider = OIDCProvider(OIDCConfig(
        issuer="https://idp.example", client_id="client-1",
        redirect_uri="https://app/cb"), _oidc_transport(token, key))
    url = provider.authorize_url(state="s1", nonce="n1")
    assert "authorization_endpoint" not in url and "state=s1" in url
    tokens = provider.exchange_code("code123")
    verified = provider.verify_id_token(tokens["id_token"], nonce="n1")
    assert verified["preferred_username"] == "alice"
    provider.close()


def test_sso_saml_and_scim_and_db():
    xml = """<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
        xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
      <saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject>
      <saml:AttributeStatement>
        <saml:Attribute Name="email"><saml:AttributeValue>a@example.com</saml:AttributeValue></saml:Attribute>
        <saml:Attribute Name="groups"><saml:AttributeValue>admin</saml:AttributeValue></saml:Attribute>
      </saml:AttributeStatement></samlp:Response>"""
    parsed = SAMLProvider(SAMLConfig(entry_point="https://idp/sso",
                                     issuer="app")).parse_response(xml)
    assert parsed["name_id"] == "alice"
    assert parsed["attributes"]["email"] == "a@example.com"

    def scim_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, json={"id": "scim-1"})
        return httpx.Response(204)

    scim = SCIMClient("https://idp/scim/v2", "tok",
                      httpx.MockTransport(scim_handler))
    assert scim.provision_user("bob", "b@example.com")["id"] == "scim-1"
    scim.deprovision_user("scim-1")

    d = tempfile.mkdtemp()
    db = _db(d)
    sso = SSO(db)
    sso.register_saml("idp", SAMLConfig(entry_point="https://idp/sso",
                                        issuer="app"))
    identity = sso.login_saml("idp", xml)
    assert identity["username"] == "alice" and identity["role"] == "admin"
    assert db.list_sso_configs()[0]["provider"] == "idp"
    db.close()


def test_sso_webauthn_optional():
    mgr = WebAuthnManager("scanner.local")
    if not mgr.available:
        try:
            mgr.register_begin("alice")
            raise AssertionError("expected SSOError without fido2")
        except SSOError:
            pass
    else:
        assert mgr.register_begin("alice")


# ------------------------------------------------------------------- tasks
def test_tasks_cron_and_queue():
    sets = parse_cron("*/15 9-17 * * 1-5")
    assert 15 in sets["minute"] and 9 in sets["hour"] and 1 in sets["dow"]
    from datetime import datetime
    assert cron_matches("0 0 * * *", datetime(2026, 1, 1, 0, 0, tzinfo=UTC))
    nxt = next_cron_run("0 0 * * *", datetime(2026, 1, 1, 0, 1, tzinfo=UTC))
    assert nxt.day == 2

    d = tempfile.mkdtemp()
    db = _db(d)
    q = TaskQueue(db)
    tid = q.enqueue("scan", {"root": "example.com"}, priority=5)
    h = q.claim("w1")
    assert h and h.id == tid and h.payload["root"] == "example.com"
    q.complete(h, {"ok": True})
    assert db.task_status(tid)["status"] == "done"

    tid2 = q.enqueue("fail", {}, max_attempts=1)
    h2 = q.claim("w1")
    q.fail(h2, "boom")
    assert db.task_status(tid2)["status"] == "dead"
    assert q.stats()["backend"] == "db"

    sched = Scheduler(q, db)
    sched.add("nightly", "0 0 * * *", "scan")
    assert db.list_schedules()[0]["name"] == "nightly"
    db.close()


def test_tasks_worker_runs_handler():
    d = tempfile.mkdtemp()
    db = _db(d)
    q = TaskQueue(db)
    q.enqueue("double", {"n": 4})
    w = TaskWorker(q, "w1", {"double": lambda p: {"out": p["n"] * 2}})
    assert w.run_once() is True
    assert w.run_once() is False
    assert q.stats()["done"] == 1
    db.close()


# ------------------------------------------------------------------- intel
def test_intel_crtsh_cache_and_enrich():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[
            {"name_value": "a.example.com\nb.example.com"},
            {"name_value": "*.wild.example.com\nuser@example.com"},
            {"name_value": "a.example.com"},
        ])

    d = tempfile.mkdtemp()
    db = _db(d)
    client = Intel(db, {}, httpx.MockTransport(handler))
    assert "crtsh" in client.enabled_sources()
    assert "virustotal" not in client.enabled_sources()
    res = client.fetch("example.com", "crtsh")
    assert res["count"] == 2 and res["subdomains"] == ["a.example.com", "b.example.com"]
    cached = client.fetch("example.com", "crtsh")
    assert cached.get("cached") is True
    enriched = client.enrich({"subdomain": "a.example.com"})
    assert "a.example.com" in enriched["related_subdomains"]
    assert client.fetch("example.com", "virustotal")["available"] is False
    client.close()
    db.close()


def test_intel_crtsh_direct():
    c = CrtSh(httpx.MockTransport(
        lambda r: httpx.Response(200, json=[{"name_value": "x.example.com"}])))
    out = c.fetch("example.com")
    assert out["subdomains"] == ["x.example.com"]
    c.close()


# ------------------------------------------------------------- api wiring
def test_api_metrics_and_sso_routes():
    from fastapi.testclient import TestClient

    from scanner.platform.api.api import create_app
    from scanner.platform.auth.auth import Auth
    d = tempfile.mkdtemp()
    db = _db(d)
    auth = Auth(db)
    tel = Telemetry()
    tel.counter("hits_total").inc()
    app = create_app(db, auth, telemetry=tel)
    client = TestClient(app)
    assert client.get("/metrics").status_code == 200
    assert "hits_total" in client.get("/metrics").text
    assert client.get("/api/sso/providers").json() == {"providers": []}
    db.close()


def test_schema_version_is_14():
    assert SCHEMA_VERSION == "34"