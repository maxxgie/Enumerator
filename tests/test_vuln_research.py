import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.vuln_research import (
    VulnResearchEngine, detect_context, PAYLOAD_LEVELS, SUPPORTED_CLASSES)


def _db():
    db = Database(tempfile.mkdtemp() + "/vuln-research.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _engine(db, pid, **cfg):
    return VulnResearchEngine.for_program(
        db, pid, {"vuln": {"request_delay": 0, **cfg}})


def test_schema_version_is_20():
    assert SCHEMA_VERSION == "30"


def test_supported_classes_and_levels():
    assert {"xss", "sqli", "ssti", "ssrf", "redirect", "upload",
            "traversal"} <= SUPPORTED_CLASSES
    assert PAYLOAD_LEVELS == {"safe", "balanced"}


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
    assert len(safe) == 1 and len(balanced) == 2
    sqli = engine._payloads("sqli", "unknown", "safe", "kiloTest")
    assert {p["id"] for p in sqli} == {
        "sqli_quote", "sqli_bool_true", "sqli_bool_false"}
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
    cand = db.get_vuln_candidate(pid, out["candidate_id"])
    assert cand["class"] == "xss" and cand["rule"].startswith("vuln.xss")
    assert db.list_vuln_payloads(out["candidate_id"])
    assert db.list_vuln_evidence(out["candidate_id"])
    db.close()


def test_negative_control_downgrades_to_needs_manual():
    db, pid = _db()
    engine = _engine(db, pid)
    baseline = {"status": 200, "body": "home", "body_size": 4}
    # both the payload and the benign control reflect the marker → inconclusive
    probes = {
        "xss_ctx": {"status": 200, "body": "<b>kiloTest</b>",
                    "body_size": 15},
        "negative_control": {"status": 200, "body": "kiloTest",
                             "body_size": 8},
    }
    out = engine.scan("xss", "https://example.com/q", param="q",
                      baseline=baseline, probes=probes, marker="kiloTest")
    assert out["candidate_id"] is not None
    assert out["status"] == "needs_manual"
    assert out["confidence"] == "low"
    assert out["negative_control_triggered"] is True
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
    db.close()


def test_egress_guard_blocks_out_of_scope_and_non_http():
    db, pid = _db()
    engine = _engine(db, pid)
    for bad in ("ftp://example.com/x", "https://evil.example.net/x"):
        try:
            engine.scan("xss", bad, baseline={}, probes={})
        except Exception as exc:  # noqa: BLE001
            assert "scope" in str(exc).lower() or "non-http" in str(exc).lower()
        else:
            raise AssertionError(f"expected guard failure for {bad}")
    db.close()


def test_api_routes():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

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
         "probes": {"xss_ctx": {"status": 200, "body": "<b>kiloTest</b>",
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