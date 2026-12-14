import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.vuln_research import (
    INJECTION_CLASSES,
    PAYLOAD_LEVELS,
    SUPPORTED_CLASSES,
    VulnResearchEngine,
    detect_context,
)


def _db():
    db = Database(tempfile.mkdtemp() + "/vuln-research.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _engine(db, pid, **cfg):
    return VulnResearchEngine.for_program(
        db, pid, {"vuln": {"request_delay": 0, **cfg}})


def test_schema_version_is_20():
    assert SCHEMA_VERSION == "39"


def test_supported_classes_and_levels():
    assert {"xss", "sqli", "ssti", "ssrf", "redirect", "upload",
            "traversal"} <= SUPPORTED_CLASSES
    assert {"safe", "balanced"} == PAYLOAD_LEVELS
    # audit_discovered (active_confirm) must also try the syntax classes,
    # not only classic injection classes.
    assert "xss" in INJECTION_CLASSES and "traversal" in INJECTION_CLASSES


def test_detect_context_variants():
    assert detect_context("<div>hello") == "html"
    assert detect_context('<input value="abc') == "attr"
    assert detect_context("<script>var x=1;</script>") == "js"
    assert detect_context("plain text", location="url") == "url"
    assert detect_context("nothing here") == "unknown"


def test_payload_selection_safe_vs_balanced():
    db, pid = _db()
    engine = _engine(db, pid)
    safe = engine._payloads("xss", "html", "safe", "kiloTest")
    balanced = engine._payloads("xss", "html", "balanced", "kiloTest")
    # Safe level sends the detected-context payload plus the other context
    # breakouts; balanced adds the svg + event-handler evasion variants.
    assert len(safe) == 4 and len(balanced) == 13
    sqli = engine._payloads("sqli", "unknown", "safe", "kiloTest")
    assert {p["id"] for p in sqli} == {
        "sqli_quote", "sqli_bool_true", "sqli_bool_false",
        "sqli_or_true", "sqli_or_false",
        "sqli_num_true", "sqli_num_false"}
    db.close()


def test_xss_reflected_candidate_with_evidence():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "<div>home</div>", "body_size": 15}
    probes = {
        "xss_ctx": {"status": 200,
                    "body": "<div><b>kiloTest</b></div>",
                    "body_size": 27},
        "negative_control": {"status": 200, "body": "<div>home</div>",
                             "body_size": 15},
    }
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "candidate"
    assert out["triggered"] >= 1
    assert any(r["syntax_seen"] for r in out["results"])
    cand = db.get_vuln_candidate(pid, out["candidate_id"])
    assert cand["class"] == "xss" and cand["rule"].startswith("vuln.xss")
    assert db.list_vuln_payloads(out["candidate_id"])
    assert db.list_vuln_evidence(out["candidate_id"])
    db.close()


def test_negative_control_downgrades_to_needs_manual():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "<div>home</div>", "body_size": 15}
    # The benign control also yields the full attack syntax (<b>marker</b>),
    # e.g. the app wraps the reflected value in those tags itself, so the
    # differential is inconclusive.
    probes = {
        "xss_ctx": {"status": 200, "body": "<div><b>kiloTest</b></div>",
                    "body_size": 27},
        "negative_control": {"status": 200, "body": "<div><b>kiloTest</b></div>",
                             "body_size": 27},
    }
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "needs_manual"
    assert out["confidence"] == "low"
    assert out["negative_control_triggered"] is True
    db.close()


def test_echoing_param_xss_not_downgraded_by_benign_reflection():
    # Gruyere regression: uid is echoed verbatim for both the attack payload
    # and the benign marker. Only the attack reflects its syntax, so this is
    # a real reflected XSS and must not be downgraded to needs_manual.
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "<div>home</div>", "body_size": 15}
    probes = {
        "xss_ctx": {"status": 200,
                    "body": "<h2><b>kiloTest</b></h2><div>kiloTest</div>",
                    "body_size": 42},
        "negative_control": {"status": 200,
                             "body": "<h2>kiloTest</h2><div>kiloTest</div>",
                             "body_size": 35},
    }
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "candidate"
    assert out["negative_control_triggered"] is False
    assert out["triggered"] >= 1
    assert any(r["syntax_seen"] for r in out["results"])
    db.close()


def test_xss_marker_only_reflection_not_triggered():
    # Tags stripped/escaped: only the bare marker reflects. That is not XSS.
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "<div>home</div>", "body_size": 15}
    probes = {
        "xss_ctx": {"status": 200, "body": "<div>kiloTest</div>",
                    "body_size": 20},
        "negative_control": {"status": 200, "body": "<div>kiloTest</div>",
                             "body_size": 20},
    }
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is None
    assert out["status"] == "clear"
    assert out["triggered"] == 0
    db.close()


def test_traversal_reflected_syntax_candidate_and_marker_only_clear():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "home", "body_size": 4}
    payload = "..%2f..%2f..%2f" + "kiloTest"
    probes = {
        "traversal_marker": {"status": 200,
                             "body": f"result: {payload} done",
                             "body_size": 9 + len(payload) + 5},
        "negative_control": {"status": 200, "body": "result: kiloTest done",
                             "body_size": 21},
    }
    out = engine.scan("traversal", "https://example.com/f", param="f",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "candidate"
    assert out["negative_control_triggered"] is False
    # Marker alone (no ../ sequence) must not fire.
    probes2 = {
        "traversal_marker": {"status": 200, "body": "result: kiloTest done",
                             "body_size": 21},
        "negative_control": {"status": 200, "body": "result: kiloTest done",
                             "body_size": 21},
    }
    out2 = engine.scan("traversal", "https://example.com/f", param="f",
                       baseline=baseline, probes=probes2, marker="kiloTest")
    assert out2["candidate_id"] is None
    assert out2["status"] == "clear"
    db.close()


def test_sqli_boolean_differential():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "welcome", "body_size": 7}
    probes = {
        "sqli_quote": {"status": 200, "body": "welcome", "body_size": 7},
        "sqli_bool_true": {"status": 200, "body": "welcome alice",
                           "body_size": 13},
        "sqli_bool_false": {"status": 200, "body": "welcome",
                            "body_size": 7},
        "negative_control": {"status": 200, "body": "welcome",
                             "body_size": 7},
    }
    out = engine.scan("sqli", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert any(r["payload_id"] == "sqli_bool_true" and r["triggered"]
               for r in out["results"])
    # the pair differential is attributed to TRUE only
    assert not any(r["payload_id"] == "sqli_bool_false" and r["triggered"]
                   for r in out["results"])
    db.close()


def test_sqli_boolean_pair_identical_masked_bodies_clears_both():
    # Gruyere regression: an echoing parameter changes the body for both
    # boolean payloads vs baseline, but TRUE and FALSE are identical once
    # the echoed payload is masked out -> no boolean signal.
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "welcome", "body_size": 7}
    true_body = "you searched for kiloTest' AND '1'='1 welcome"
    false_body = "you searched for kiloTest' AND '1'='2 welcome"
    probes = {
        "sqli_quote": {"status": 200, "body": "welcome", "body_size": 7},
        "sqli_bool_true": {"status": 200, "body": true_body,
                           "body_size": len(true_body)},
        "sqli_bool_false": {"status": 200, "body": false_body,
                            "body_size": len(false_body)},
        "negative_control": {"status": 200,
                             "body": "you searched for kiloTest welcome",
                             "body_size": 33},
    }
    out = engine.scan("sqli", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is None
    assert out["status"] == "clear"
    by_id = {r["payload_id"]: r for r in out["results"]}
    assert by_id["sqli_bool_true"]["triggered"] is False
    assert by_id["sqli_bool_false"]["triggered"] is False
    assert by_id["sqli_bool_true"]["reason"] == "boolean_pair_identical"
    db.close()


def test_egress_guard_blocks_out_of_scope_and_non_http():
    db, pid = _db()
    engine = _engine(db, pid)
    for bad in ("ftp://example.com/x", "https://evil.example.net/x"):
        try:
            engine.scan("xss", bad, baseline={}, probes={})
        except Exception as exc:
            assert "scope" in str(exc).lower() or "non-http" in str(exc).lower()
        else:
            raise AssertionError(f"expected guard failure for {bad}")
    db.close()


def test_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("vulnsec", "vulnsec@example.com", "Str0ng!Passw0rd",
                     role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "vulnsec")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "POST", "/api/vuln/scan", {"X-API-Key": key},
        {"program_id": pid, "class": "xss", "location": "https://example.com/q",
         "param": "q", "marker": "kiloTest",
         "baseline": {"status": 200, "body": "home", "body_size": 4},
         "probes": {"xss_ctx": {"status": 200, "body": "<i>kiloTest</i>",
                                "body_size": 15},
                    "negative_control": {"status": 200, "body": "kiloTest",
                                         "body_size": 8}}})
    assert status == 200
    assert body["result"]["candidate_id"] is not None
    status, body = api.handle(
        "GET", f"/api/vuln/candidates?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["candidates"]
    # out-of-scope scan is rejected without network access
    status, body = api.handle(
        "POST", "/api/vuln/scan", {"X-API-Key": key},
        {"program_id": pid, "class": "xss",
         "location": "https://evil.example.net/x"})
    assert status == 400
    db.close()


class _ReflectHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.path).query)
        value = (q.get("q") or [""])[0]
        body = f"<div>{value}</div>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


def test_integration_local_reflecting_app():
    server = HTTPServer(("127.0.0.1", 0), _ReflectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        db = Database(tempfile.mkdtemp() + "/vuln-int.db")
        pid = db.create_program("p")
        db.add_scope_rule(pid, "allow", "domain", "127.0.0.1")
        engine = VulnResearchEngine.for_program(
            db, pid, {"vuln": {"request_delay": 0, "allow_private": True}})
        out = engine.scan("xss", f"http://127.0.0.1:{port}/q", param="q",
                          marker="kiloInt")
        assert out["candidate_id"] is not None
        assert out["context"] in ("html", "unknown")
        db.close()
    finally:
        server.shutdown()


def test_marker_not_in_evidence_when_random():
    db, pid = _db()
    engine = _engine(db, pid)
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline={"status": 200, "body": "home",
                                "body_size": 4},
                      probes={"xss_ctx": {"status": 200, "body": "x",
                                          "body_size": 1},
                              "negative_control": {"status": 200,
                                                   "body": "x",
                                                   "body_size": 1}})
    # no trigger → no candidate, but scan still returns a structured result
    assert out["candidate_id"] is None
    assert out["status"] == "clear"
    db.close()

def test_nosql_and_ldap_payloads_and_candidate():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "welcome", "body_size": 7}
    probes = {
        "nosql_ne": {"status": 200, "body": "welcome kiloTest",
                     "body_size": 18},
        "nosql_op": {"status": 200, "body": "welcome", "body_size": 7},
        "negative_control": {"status": 200, "body": "welcome",
                             "body_size": 7},
    }
    out = engine.scan("nosql", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    ldap_probes = {
        "ldap_wildcard": {"status": 200, "body": "welcome kiloTest",
                          "body_size": 18},
        "ldap_scope": {"status": 200, "body": "welcome", "body_size": 7},
        "negative_control": {"status": 200, "body": "welcome",
                             "body_size": 7},
    }
    out2 = engine.scan("ldap", "https://example.com/q", param="q",
                       baseline=baseline, probes=ldap_probes, marker="kiloTest")
    assert out2["candidate_id"] is not None
    db.close()


def test_injection_audit_runs_all_classes():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "welcome", "body_size": 7}
    out = engine.audit("https://example.com/q", param="q",
                       classes=["sqli", "nosql"], baseline=baseline,
                       probes={"negative_control": baseline})
    assert out["classes"] == ["sqli", "nosql"]
    assert len(out["results"]) == 2
    db.close()


def test_time_based_blind_sqli_candidate():
    db, pid = _db()
    engine = _engine(db, pid, payload_level="balanced", time_threshold=2,
                     time_repeats=2, time_delay=3)
    baseline = {"status": 200, "body": "welcome", "body_size": 7,
                "elapsed_ms": 10}
    probes = {
        "sqli_time": {"status": 200, "body": "welcome", "body_size": 7,
                      "elapsed_ms": 3000, "reproducible": True},
        "negative_control": {"status": 200, "body": "welcome",
                             "body_size": 7, "elapsed_ms": 10},
    }
    out = engine.scan("sqli", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "candidate"
    db.close()


def test_time_based_not_reproducible_downgrades():
    db, pid = _db()
    engine = _engine(db, pid, payload_level="balanced", time_threshold=2,
                     time_repeats=2)
    baseline = {"status": 200, "body": "welcome", "body_size": 7,
                "elapsed_ms": 10}
    probes = {
        "sqli_time": {"status": 200, "body": "welcome", "body_size": 7,
                      "elapsed_ms": 3000, "reproducible": False},
        "negative_control": {"status": 200, "body": "welcome",
                             "body_size": 7, "elapsed_ms": 10},
    }
    out = engine.scan("sqli", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is None
    assert out["status"] == "clear"
    db.close()


def test_audit_discovered_uses_parameter_intel():
    db, pid = _db()
    db.record_parameter_intel(pid, "q", location="query",
                              endpoint="https://example.com/search",
                              method="GET", category="search")
    engine = _engine(db, pid)
    calls = []

    def requester(method, url, body, headers):
        calls.append(url)
        return {"status": 200, "body": "ok", "body_size": 2, "elapsed_ms": 1}

    out = engine.audit_discovered(classes=["sqli"], requester=requester)
    assert out["discovered"] == 1
    assert calls
    db.close()
