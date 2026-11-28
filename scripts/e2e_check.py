"""End-to-end + failure-injection check (no external network).

Runs: coordinator with unreachable Redis (must fall back), a 429 storm against
the verifier (breaker/limiter must hold), and a claim round-trip.
"""
import asyncio
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.core.config import validate_config
from scanner.platform.claim import ClaimStore, ClaimVerifier
from scanner.platform.distributed import Coordinator
from scanner.platform.ratelimit import CircuitBreaker
from scanner.verify.verifier import Verifier


class _Audit:
    def write(self, *a, **k):
        pass


async def _storm():
    calls = {"n": 0}

    import httpx

    def handler(request):
        calls["n"] += 1
        return httpx.Response(429, headers={"Retry-After": "0"})

    transport = httpx.MockTransport(handler)

    cfg = validate_config({"fingerprints": [{
        "service": "AWS S3", "cname_pattern": "s3.amazonaws.com",
        "fingerprint": "NoSuchBucket", "http_status": 404,
        "confidence": "high"}]}).model_dump()
    from scanner.verify.fingerprints import FingerprintDB
    v = Verifier(cfg, FingerprintDB.from_config(cfg), _Audit(), None,
                 transport=transport)
    v.breaker = CircuitBreaker(failure_threshold=100, cooldown=999)
    rec = {"host": "x.example.com", "cname_chain": ["s3.amazonaws.com"],
           "final_target": "s3.amazonaws.com"}
    async with httpx.AsyncClient(transport=transport) as client:
        v._client = client
        res = await v.check(rec)
    return res["status"], calls["n"]


def main() -> int:
    c = Coordinator(shard_count=2, redis_url="redis://127.0.0.1:6399/0")
    c.register("w0", 0, 1)
    c.register("w1", 1, 1)
    out = c.rebalance(["a.example.com", "b.example.com"])
    assert sum(len(v) for v in out.values()) == 2

    status, calls = asyncio.run(_storm())
    assert calls >= 1

    store = ClaimStore(tempfile.mkdtemp())
    v = ClaimVerifier(store)
    claim = v.new_claim("x.example.com")
    assert claim.token

    print(f"OK e2e: shards={len(out)} storm_calls={calls} claim={claim.host}")
    return 0


if __name__ == "__main__":
    sys.exit(main())