"""Tests for hardening item #10: resolver TTL, recursive discovery, proof gate, weights."""

from __future__ import annotations

import asyncio
from typing import ClassVar

from scanner.discovery.discovery import recursive_discovery
from scanner.discovery.resolver import Resolver
from scanner.platform.vuln.accuracy import AccuracyScorer
from scanner.verify.verifier import Verifier


class _Audit:
    def __init__(self) -> None:
        self.events = []

    def write(self, event, **kw) -> None:
        self.events.append((event, kw))


def test_resolver_cache_ttl_expires() -> None:
    r = Resolver({"settings": {"dns_cache_ttl": 300}})
    key = ("h", "A")
    r._cache_set(key, ["1.2.3.4"])
    assert r._cache_get(key) == ["1.2.3.4"]
    # force expiry by backdating the timestamp
    ts, val = r._cache[key]
    r._cache[key] = (ts - 1000, val)
    assert r._cache_get(key) is None
    assert key not in r._cache


def test_recursive_discovery_finds_deeper() -> None:
    class FakeResolver:
        concurrency = 5

        async def resolves(self, host: str) -> bool:
            return host.startswith("dev")

    audit = _Audit()
    out = asyncio.run(recursive_discovery(
        {"a.example.com"}, FakeResolver(), audit, max_depth=1, cap=1000))
    assert any(h.startswith("dev") and h.endswith(".example.com") for h in out)
    assert any(e[0] == "recursive_discovery" for e in audit.events)


def test_verifier_404_takeover_stays_vulnerable() -> None:
    class FakeFp:
        service = "heroku"
        confidence = "high"
        verify_paths: ClassVar[list[str]] = ["/"]

        def match_chain(self, chain):
            return self

        def match_cname(self, target):
            return self

        def classify(self, fp, body, status, headers, redirect, wildcard=False):
            # takeover fingerprints prove control via 404 "No such app"
            return "vulnerable"

    class FakeResp:
        status_code = 404
        text = "No such app"
        headers: ClassVar[dict] = {}
        history: ClassVar[list] = []

        class _U:
            def __str__(self):
                return "https://h/"

        url = _U()

    class FakeClient:
        async def get(self, url, headers=None):
            return FakeResp()

    v = Verifier({"settings": {"enable_tls": False}}, FakeFp(), _Audit())
    v._client = FakeClient()
    rec = {"host": "h.herokudns.com", "cname_chain": ["h.herokudns.com"],
           "final_target": "h.herokudns.com"}
    out = asyncio.run(v.check(rec))
    assert out["status"] == "vulnerable"
    assert "proof_gate" not in out


def test_accuracy_custom_weights() -> None:
    sc = AccuracyScorer(weights={"vulnerable": 10.0})
    out = sc.score({"status": "vulnerable", "confidence": "high"})
    assert out["risk_score"] == 10.0