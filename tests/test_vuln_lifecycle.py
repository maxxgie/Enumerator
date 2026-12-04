import json
import tempfile

from scanner.core.db import Database
from scanner.platform.vuln.vuln_lifecycle import (
    Candidate,
    CandidateDiscovery,
    FindingCorrelation,
    RequestMaterializer,
    ResponseNormalizer,
    ValidationStandard,
)


def _db():
    db = Database(tempfile.mkdtemp() + "/life.db")
    pid = db.create_program("p")
    return db, pid


def test_discovery_merges_and_dedupes():
    db, pid = _db()
    db.record_parameter_intel(pid, "id", location="query",
                              endpoint="https://example.com/api/items/1",
                              method="GET", risk="high", category="object_id",
                              value_sample="1")
    db.add_api_endpoint(pid, "GET", "https://example.com/api/items/1",
                        params=[{"name": "id", "location": "query"}])
    disc = CandidateDiscovery(db, pid)
    params = list(disc.iter_parameters())
    keys = {p.key() for p in params}
    # same (endpoint, method, name, location) from two sources -> one candidate
    assert len(keys) == len(params)
    assert any(p.name == "id" and p.source == "parameter_intel" for p in params)
    db.close()


def test_object_id_detection():
    db, pid = _db()
    db.record_parameter_intel(pid, "account_id", location="query",
                              endpoint="https://example.com/api/me",
                              method="GET", category="object_id")
    db.record_parameter_intel(pid, "q", location="query",
                              endpoint="https://example.com/api/search",
                              method="GET", category="search")
    disc = CandidateDiscovery(db, pid)
    ids = [p.name for p in disc.iter_object_ids()]
    assert "account_id" in ids
    assert "q" not in ids
    db.close()


def test_materializer_query_path_json_header_cookie():
    m = RequestMaterializer()
    base = "https://example.com"
    q = m.materialize(Candidate("id", "query", "https://example.com/a?x=1"),
                      "42", base_url=base)
    assert "id=42" in q["url"] and "x=1" in q["url"]
    p = m.materialize(Candidate("id", "path", "https://example.com/a/{id}"),
                      "42", base_url=base)
    assert "/a/42" in p["url"]
    j = m.materialize(Candidate("id", "json", "https://example.com/a", method="POST"),
                      "42", base_url=base)
    assert json.loads(j["body"]) == {"id": "42"}
    assert "json" in j["headers"]["Content-Type"]
    h = m.materialize(Candidate("X-Trace", "header", "https://example.com/a"),
                      "abc", base_url=base)
    assert h["headers"]["X-Trace"] == "abc"
    c = m.materialize(Candidate("sid", "cookie", "https://example.com/a"),
                      "abc", base_url=base)
    assert "sid=abc" in c["headers"]["Cookie"]
    # method GET with json location falls back to query
    g = m.materialize(Candidate("id", "json", "https://example.com/a", method="GET"),
                      "42", base_url=base)
    assert "id=42" in g["url"]


def test_normalizer_masks_volatile_fields():
    n = ResponseNormalizer()
    body = json.dumps({"id": 1, "timestamp": "2026-01-01T00:00:00Z",
                       "csrf_token": "abc123", "name": "alice"})
    out = n.normalize({"status": 200, "headers": {"Content-Type": "application/json",
                                                  "Date": "now"}, "body": body})
    assert "2026-01-01" not in out["body"]
    assert "abc123" not in out["body"]
    assert "alice" in out["body"]
    assert out["headers"]["Date"].startswith("\u2026")


def test_validation_standard():
    v = ValidationStandard()
    assert v.classify(differential=False, negative_triggered=False)["status"] == "clear"
    r = v.classify(differential=True, negative_triggered=True)
    assert r["status"] == "needs_manual"
    r2 = v.classify(differential=True, negative_triggered=False,
                    timing={"reproducible": False})
    assert r2["status"] == "needs_manual"
    r3 = v.classify(differential=True, negative_triggered=False,
                    timing={"reproducible": True})
    assert r3["status"] == "candidate"


def test_correlation_key_stable():
    a = FindingCorrelation.candidate_key(1, "sqli", "https://e/a", "id", "GET")
    b = FindingCorrelation.candidate_key(1, "SQLI", "https://e/a", "id", "get")
    c = FindingCorrelation.candidate_key(1, "sqli", "https://e/b", "id", "GET")
    assert a == b
    assert a != c
    db, pid = _db()
    db.close()