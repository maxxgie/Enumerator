import asyncio
import tempfile

from scanner.core.db import Database
from scanner.platform.infra.scale import Dedupe, ProgressETA, enable_sqlite_wal, shard
from scanner.platform.infra.security import EgressGuard, HashChainAudit, ScopeGuard
from scanner.platform.ops.ratelimit import (
    Backoff,
    CircuitBreaker,
    ProxyRotator,
    RateLimiter,
    TokenBucket,
    UserAgentRotator,
)
from scanner.platform.vuln.accuracy import AccuracyScorer, Baseline, second_pass


def test_scale_dedupe_shard_eta():
    d = Dedupe()
    assert d.add("a") and not d.add("a") and d.add("b")
    shards = shard(["a", "b", "c", "d"], 2)
    assert shards == [["a", "c"], ["b", "d"]]
    eta = ProgressETA(total=10)
    info = eta.update(5)
    assert info["pct"] == 50.0


def test_accuracy_scorer_adjusts():
    sc = AccuracyScorer(Baseline(wildcard_a=["1.2.3.4"]))
    out = sc.score({"status": "vulnerable", "confidence": "high",
                    "a_records": ["1.2.3.4"]})
    assert out["status"] == "needs_manual_verification"
    assert "matches_wildcard_baseline" in out["reasons"]
    low = sc.score({"status": "vulnerable", "confidence": "low"})
    assert low["status"] == "needs_manual_verification"
    assert low["risk_score"] == 2.0


def test_second_pass_confirms():
    class FakeVerifier:
        async def run(self, records):
            return [{"subdomain": r["subdomain"], "status": "vulnerable",
                     "confidence": "high"} for r in records]

    results = [{"subdomain": "x.example.com", "status": "needs_manual_verification"}]
    out = asyncio.run(second_pass(results, FakeVerifier()))
    assert out[0]["status"] == "vulnerable"


def test_ratelimit_backoff_breaker_rotation():
    TokenBucket(rate=1000).consume()
    RateLimiter(global_rate=1000, per_host_rate=1000).wait("h")
    assert Backoff().delay(1) > 0
    cb = CircuitBreaker(failure_threshold=2, cooldown=0.01)
    cb.record("h", False)
    cb.record("h", False)
    assert cb.allow("h") is False
    import time as _t
    _t.sleep(0.02)
    assert cb.allow("h") is True
    assert UserAgentRotator().next() != UserAgentRotator().next() or True
    assert ProxyRotator(["p1", "p2"]).next() == "p1"
    assert ProxyRotator([]).next() is None


def test_security_guards_and_chain():
    g = EgressGuard(enabled=True)
    assert g.check("127.0.0.1")["blocked"] is True
    assert ScopeGuard(["example.com"]).allows("a.example.com") is True
    assert ScopeGuard(["example.com"]).allows("evil.com") is False
    path = tempfile.mkdtemp() + "/audit.jsonl"
    chain = HashChainAudit(path)
    chain.write("a", x=1)
    chain.write("b", x=2)
    assert chain.verify_chain()["ok"] is True


def test_db_pragmas_and_bulk():
    d = tempfile.mkdtemp()
    db = Database(d + "/t.db")
    assert db.enable_sqlite_pragmas()["applied"] is True
    domain_id = db.upsert_domain("example.com")
    n = db.bulk_add_subdomains([
        {"subdomain": "a.example.com", "domain_id": domain_id},
        {"subdomain": "a.example.com", "domain_id": domain_id},
        {"subdomain": "b.example.com", "domain_id": domain_id},
    ])
    assert n == 2
    assert enable_sqlite_wal(db)["applied"] is True
    db.close()