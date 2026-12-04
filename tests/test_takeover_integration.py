import asyncio

from scanner.core.config import validate_config
from scanner.core.db import Database
from scanner.platform.intel.intelligence import IntelStore
from scanner.risk.risk import score
from scanner.verify.fingerprints import FingerprintDB
from scanner.verify.verifier import Verifier, provider_from_chain


class _Audit:
    def write(self, *a, **k):
        pass


def _cfg():
    return validate_config({"fingerprints": [{
        "service": "AWS S3", "cname_pattern": "s3.amazonaws.com",
        "fingerprint": "NoSuchBucket", "http_status": 404,
        "confidence": "high"}]}).model_dump()


def test_provider_detection():
    assert provider_from_chain(["x.github.io"]) == "github pages"
    assert provider_from_chain(["x.herokuapp.com"]) == "heroku"
    assert provider_from_chain(["x.example.com"]) is None


def test_dangling_cname_without_a_records_is_manual():
    cfg = _cfg()
    v = Verifier(cfg, FingerprintDB.from_config(cfg), _Audit())
    rec = {"host": "x.example.com", "cname_chain": ["x.example.com"],
           "final_target": None, "a_records": [], "aaaa_records": []}
    out = asyncio.run(v.check(rec))
    assert out["status"] == "needs_manual_verification"
    assert "dangling" in out["evidence"]


def test_proof_confirmed_raises_risk():
    base = {"status": "vulnerable", "matched_service": "AWS S3",
            "confidence": "high"}
    low = score(dict(base))
    high = score({**base, "proof": {"level": "confirmed"}})
    assert high["confidence"] >= low["confidence"]
    assert high["priority"] >= low["priority"]


def test_scan_results_link_to_intelligence():
    import tempfile
    db = Database(tempfile.mkdtemp() + "/i.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    store = IntelStore.for_program(db, pid)
    results = [{"subdomain": "api.example.com", "cname_chain": ["lb.aws"],
                "final_target": "lb.aws", "matched_service": "AWS ELB",
                "confidence": 80, "http_status": 200}]
    store.ingest_scan("example.com", results, source="takeover")
    scored = store.score("api.example.com")
    assert scored["total"] > 0
    assert db.list_intel(pid, asset_value="api.example.com")
    db.close()