import asyncio
import tempfile

from scanner.platform.authorization import (Authorization, AuthorizationError,
                                   enforce)
from scanner.core.config import validate_config
from scanner.verify.validate import ContentHistory, Validator, safe_poc


def test_authorization_gate():
    cfg = {"settings": {"require_authorization": True},
           "authorization": {"program": "p1", "roots": ["example.com"],
                             "actions": ["scan"]}}
    assert enforce("a.example.com", cfg).program == "p1"
    try:
        enforce("evil.com", cfg)
        assert False, "should refuse"
    except AuthorizationError:
        pass
    open_cfg = {"settings": {"require_authorization": False}}
    assert enforce("anything.net", open_cfg) is None


def test_authorization_expiry():
    a = Authorization(program="p", roots=["example.com"],
                      actions={"scan"}, expires="2000-01-01T00:00:00+00:00")
    assert a.covers("example.com") is False


def test_safe_poc_non_destructive():
    poc = safe_poc({"subdomain": "x.example.com"})
    assert poc["destructive"] is False
    assert poc["canary_value"].startswith("takeover-verification=")


def test_content_history_diff():
    d = tempfile.mkdtemp()
    h = ContentHistory(d)
    first = h.snapshot("x.example.com", "vulnerable", "aaa")
    assert first["changed"] is False
    second = h.snapshot("x.example.com", "vulnerable", "bbb")
    assert second["changed"] is True
    assert second["previous_hash"] == "aaa"


def test_validator_stable_and_evidence():
    class FakeVerifier:
        async def run(self, records):
            return [{"subdomain": records[0]["host"], "status": "vulnerable",
                     "content_hash": "h", "http_status": 200}]

    results = [{"subdomain": "x.example.com", "status": "vulnerable",
                "content_hash": "h", "http_status": 200,
                "cname_chain": ["c.example.net"]}]
    out = asyncio.run(Validator(history_dir=tempfile.mkdtemp(),
                                repeats=2, verifier=FakeVerifier()).run(results))
    assert len(out) == 1
    assert out[0].stable is True
    assert out[0].repeats == 2
    assert out[0].evidence["matched_service"] is None
    assert Validator.digest(out[0])


def test_config_authorization_parsed():
    cfg = validate_config({"authorization": {"program": "p",
                                             "roots": ["example.com"]}})
    assert cfg.authorization.roots == ["example.com"]
    assert cfg.settings.enable_validation is True


def test_security_headers_present():
    from fastapi.testclient import TestClient
    from scanner.platform.api import create_app

    class StubAuth:
        def authenticate_key(self, k):
            return None

        def has_permission(self, role, perm):
            return False

    app = create_app(db=None, auth=StubAuth())
    r = TestClient(app).get("/openapi.json")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["Permissions-Policy"].startswith("geolocation=()")
    assert r.headers["X-Request-ID"]


def test_proof_engine_levels():
    from scanner.verify.proof import ProofEngine
    eng = ProofEngine()
    confirmed = eng.evaluate(
        {"subdomain": "x.example.com", "status": "vulnerable",
         "confidence": "high", "matched_service": "S3", "http_status": 200},
        {"stable": True})
    assert confirmed.level == "confirmed" and confirmed.score >= 80
    probable = eng.evaluate(
        {"subdomain": "y.example.com", "status": "vulnerable",
         "confidence": "low", "matched_service": "S3"},
        {"stable": False})
    assert probable.level == "probable"
    none = eng.evaluate({"subdomain": "z.example.com",
                         "status": "no_fingerprint_match"})
    assert none.level == "none"
    claimed = eng.evaluate(
        {"subdomain": "c.example.com", "status": "vulnerable",
         "matched_service": "S3", "claim_confirmed": True})
    assert claimed.level == "confirmed"


def test_distributed_sharding_and_rebalance():
    from scanner.platform.distributed import Coordinator, shard_hosts
    hosts = [f"h{i}.example.com" for i in range(10)]
    parts = shard_hosts(hosts, 3)
    assert sum(len(p) for p in parts) == 10
    c = Coordinator(shard_count=3)
    c.register("w1", 0, 0)
    c.register("w2", 1, 0)
    out = c.rebalance(hosts)
    assert set(out) == {"w1", "w2"}
    assert sum(len(v) for v in out.values()) == 10


def test_rbac_roles_and_config_defaults():
    from scanner.platform.auth import ROLES
    from scanner.core.config import Settings
    assert "scan:run" in ROLES["operator"]
    assert "*" in ROLES["admin"]
    s = Settings()
    assert s.require_authorization is True
    assert s.rate_limit_global > 0
    assert s.egress_guard is True


def test_claim_verification_dns_and_http():
    from scanner.platform.claim import ClaimStore, ClaimVerifier
    d = tempfile.mkdtemp()
    store = ClaimStore(d)

    class FakeResolver:
        async def _query(self, name, rtype):
            return ["some-txt"] if name == "x.example.com" else []

    v = ClaimVerifier(store, resolver=FakeResolver())
    c = v.new_claim("x.example.com")
    ok = asyncio.run(v.verify("x.example.com"))
    assert ok.status == "failed"
    c.token = "tok123"
    store.save(c)

    class Resolver2:
        async def _query(self, name, rtype):
            return ["tok123"] if name == "x.example.com" else []

    v2 = ClaimVerifier(store, resolver=Resolver2())
    ok2 = asyncio.run(v2.verify("x.example.com"))
    assert ok2.status == "confirmed" and ok2.method == "dns_txt"

    async def transport(url):
        return 200, "tok123", {}, ""

    v3 = ClaimVerifier(store, transport=transport)
    ok3 = asyncio.run(v3.verify("x.example.com"))
    assert ok3.status == "confirmed" and ok3.method == "http"
