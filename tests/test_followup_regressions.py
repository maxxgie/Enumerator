"""Regressions for the live-demo follow-up fixes.

Covers URL-vs-bare-host normalization in the scope/authorization gates,
exact-target prioritisation under ``--limit``, Altoro-style SQLi detection
(OR-comment boolean pair adjudicated on status/location, quote probe firing
on a 5xx status, redirects not followed), and candidate->finding validation
replaying the stored POST/form/JSON request shape.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlparse

from scanner.core.scope import ProgramScope, Scope, host_of, path_of
from scanner.main import _normalize_target, _prioritize_hosts, read_targets
from scanner.platform.auth.authorization import Authorization
from scanner.platform.vuln.validation import ValidationEngine
from scanner.platform.vuln.vuln_research import (
    VulnResearchEngine,
    _NoRedirectHandler,
    request_shape,
)

MARKER = "kiloTest"
BASELINE = {"status": 200, "headers": {},
            "body": "<html><body>clean</body></html>", "body_size": 28}


def _engine(db, pid, **cfg):
    return VulnResearchEngine.for_program(
        db, pid, {"vuln": {"request_delay": 0, **cfg}})


def _resp(status=200, body="", location=None, headers=None):
    hdrs = dict(headers or {})
    if location is not None:
        hdrs["Location"] = location
    return {"status": status, "headers": hdrs, "body": body,
            "body_size": len(body)}


# ---- host/path normalization ------------------------------------------------

def test_host_of_and_path_of_forms():
    assert host_of("https://API.Example.com:8443/v1?x=1") == "api.example.com"
    assert host_of("example.com/v1") == "example.com"
    assert host_of("example.com:8080") == "example.com"
    assert host_of("example.com.") == "example.com"
    assert host_of("https://example.com@evil.net/") == "evil.net"
    assert host_of("") == ""
    assert host_of("/just/a/path") == ""
    assert path_of("https://example.com/a/b?x=1") == "/a/b"
    assert path_of("example.com/a") == "/a"
    assert path_of("example.com") == "/"


def test_scope_matches_url_targets_against_bare_and_url_allow_entries():
    bare = Scope(allow=["example.com"], exclude=[])
    assert bare.is_in_scope("https://api.example.com/v1?q=1")
    assert bare.is_in_scope("example.com:8443/x")
    assert not bare.is_in_scope("https://evil.net/")
    url_form = Scope(allow=["https://example.com"], exclude=[])
    assert url_form.is_in_scope("api.example.com")


def test_scope_wildcard_matches_subdomains_only():
    scope = Scope(allow=["*.example.org"], exclude=[])
    assert scope.is_in_scope("api.example.org")
    assert scope.is_in_scope("https://deep.api.example.org/x")
    assert not scope.is_in_scope("example.org")


def test_program_scope_matches_url_targets():
    rules = [{"kind": "allow", "target_type": "domain",
              "value": "example.com"}]
    scope = ProgramScope.from_rules(rules)
    assert scope.is_in_scope("https://api.example.com/x?y=1")
    assert not scope.is_in_scope("https://evil.net/")
    wild = ProgramScope.from_rules(
        [{"kind": "allow", "target_type": "domain",
          "value": "*.example.com"}])
    assert wild.is_in_scope("api.example.com")
    assert wild.is_in_scope("example.com")


def test_authorization_covers_url_and_bare_forms_with_path_roots():
    auth = Authorization(program="p", roots=["example.com"],
                         actions={"scan"})
    assert auth.covers("https://api.example.com/login", "scan")
    assert auth.covers("example.com", "scan")
    assert not auth.covers("https://evil.net/", "scan")
    assert not auth.covers("example.com", "destroy")
    scoped = Authorization(program="p", roots=["https://example.com/app"],
                           actions={"scan"})
    assert scoped.covers("example.com/app", "scan")
    assert scoped.covers("https://example.com/app/x", "scan")
    assert not scoped.covers("https://example.com/other", "scan")
    assert not scoped.covers("https://example.com/application", "scan")


# ---- --limit target handling -----------------------------------------------

def test_prioritize_hosts_keeps_exact_root_first_under_limit():
    hosts = {"backup.example.com", "api.example.com", "example.com"}
    assert _prioritize_hosts(hosts, "https://example.com/", 1) == [
        "example.com"]
    assert _prioritize_hosts(hosts, "example.com", 2) == [
        "example.com", "api.example.com"]
    assert _prioritize_hosts(hosts, "example.com") == [
        "example.com", "api.example.com", "backup.example.com"]


def test_prioritize_hosts_includes_root_missing_from_discovery():
    ordered = _prioritize_hosts({"b.example.com", "a.example.com"},
                                "example.com", 1)
    assert ordered == ["example.com"]


def test_read_targets_normalizes_urls_to_bare_hosts(tmp_path):
    target_file = tmp_path / "targets.txt"
    target_file.write_text(
        "https://Example.com/login\napi.example.com:8443/x\n", encoding="utf-8")
    assert read_targets(str(target_file)) == ["example.com",
                                               "api.example.com"]
    assert read_targets("https://example.com:8443/x") == ["example.com"]
    assert _normalize_target("EXAMPLE.com.") == "example.com"


# ---- SQLi OR-pair / status adjudication -------------------------------------

def test_or_pair_differential_on_status_and_location_empty_bodies(fresh_db,
                                                                  program_id):
    engine = _engine(fresh_db, program_id, payload_level="balanced")
    baseline = _resp(302, "", "https://example.com/login.jsp")
    probes = {
        "sqli_quote": dict(baseline),
        "sqli_or_true": _resp(500, ""),
        "sqli_or_false": _resp(302, "", "https://example.com/login.jsp"),
        "negative_control": dict(baseline),
    }
    out = engine.scan("sqli", "https://example.com/doLogin", param="uid",
                      method="POST", body="uid=jsmith&passw=test",
                      baseline=baseline, probes=probes, marker=MARKER)
    assert out["candidate_id"] is not None
    by_id = {r["payload_id"]: r for r in out["results"]}
    assert by_id["sqli_or_true"]["triggered"] is True
    assert by_id["sqli_or_true"]["reason"] == "boolean_differential"
    assert by_id["sqli_or_false"]["triggered"] is False
    assert by_id["sqli_or_false"]["reason"] == "boolean_pair_suppressed"
    fresh_db.close()


def test_or_pair_identical_when_only_location_query_differs(fresh_db,
                                                            program_id):
    engine = _engine(fresh_db, program_id, payload_level="balanced")
    values = {p["id"]: p["value"]
              for p in engine._payloads("sqli", "unknown", "balanced", MARKER)}
    baseline = _resp(302, "", "https://example.com/login.jsp")
    probes = {
        "sqli_quote": dict(baseline),
        "sqli_or_true": _resp(
            302, f"err {values['sqli_or_true']}",
            "https://example.com/login.jsp?session=aaa"),
        "sqli_or_false": _resp(
            302, f"err {values['sqli_or_false']}",
            "https://example.com/login.jsp?session=bbb"),
        "negative_control": dict(baseline),
    }
    out = engine.scan("sqli", "https://example.com/doLogin", param="uid",
                      method="POST", body="uid=jsmith&passw=test",
                      baseline=baseline, probes=probes, marker=MARKER)
    assert out["candidate_id"] is None
    by_id = {r["payload_id"]: r for r in out["results"]}
    assert by_id["sqli_or_true"]["triggered"] is False
    assert by_id["sqli_or_false"]["triggered"] is False
    assert by_id["sqli_or_true"]["reason"] == "boolean_pair_identical"
    fresh_db.close()


def test_sqli_quote_500_status_without_error_text_triggers(fresh_db,
                                                           program_id):
    engine = _engine(fresh_db, program_id)
    baseline = _resp(200, "welcome")
    probes = {
        "sqli_quote": _resp(500, ""),
        "sqli_bool_true": dict(baseline),
        "sqli_bool_false": dict(baseline),
        "negative_control": dict(baseline),
    }
    out = engine.scan("sqli", "https://example.com/doLogin", param="uid",
                      method="POST", body="uid=jsmith&passw=test",
                      baseline=baseline, probes=probes, marker=MARKER)
    assert out["candidate_id"] is not None
    by_id = {r["payload_id"]: r for r in out["results"]}
    assert by_id["sqli_quote"]["triggered"] is True
    assert by_id["sqli_quote"]["reason"] == "sql_error_status"
    fresh_db.close()


def test_request_shape_sanitizes_sensitive_fields():
    form = request_shape("uid", "post", "query",
                         "uid=jsmith&passw=RealSecret123&next=/home")
    assert form == {"param": "uid", "method": "POST",
                    "input_location": "query",
                    "body": "uid=jsmith&passw=test&next=%2Fhome"}
    js = request_shape("password", "POST", "json",
                       json.dumps({"email": "a@b.c",
                                   "password": "RealSecret123",
                                   "nested": {"api_key": "abc123"}}))
    parsed = json.loads(js["body"])
    assert parsed == {"email": "a@b.c", "password": "test",
                      "nested": {"api_key": "test"}}
    assert "RealSecret123" not in js["body"] and "abc123" not in js["body"]
    leveled = request_shape("uid", "POST", "query", "uid=x",
                            payload_level="BALANCED")
    assert leveled["payload_level"] == "balanced"


# ---- no-follow requester -----------------------------------------------------

class _RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def _handle(self):
        path = urlparse(self.path).path
        if path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/target")
            self.end_headers()
            return
        body = b"landed"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


def test_default_requester_does_not_follow_redirects(fresh_db):
    assert _NoRedirectHandler().redirect_request(
        None, None, 302, "Found", {}, "/target") is None
    server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        pid = fresh_db.create_program("local")
        fresh_db.add_scope_rule(pid, "allow", "domain", "127.0.0.1")
        engine = _engine(fresh_db, pid, allow_private=True)
        out = engine._default_requester(
            "GET", f"http://127.0.0.1:{port}/redir", "", {})
        assert out["status"] == 302
        assert out["headers"].get("Location") == "/target"
        assert out["body"] == ""
        fresh_db.close()
    finally:
        server.shutdown()


# ---- validation replay of stored request shape ------------------------------

def _trigger_probes():
    return {
        "xss_ctx": _resp(200, f"<html><body><b>{MARKER}</b></body></html>"),
        "negative_control": dict(BASELINE),
    }


def _reflecting_requester(calls, field):
    """Fake app: reflects ``field`` (or returns the clean baseline).

    The baseline request carries the benign template value, attack probes
    carry payloads containing ``<b>``/``<i>`` syntax, and the negative
    control carries only the benign marker.
    """
    def requester(method, url, body, headers):
        calls.append({"method": method, "url": url, "body": body or "",
                      "headers": dict(headers or {})})
        value = ""
        if body:
            try:
                value = str(json.loads(body).get(field) or "")
            except (TypeError, ValueError):
                value = str(parse_qs(body).get(field, [""])[0])
        if not value:
            qs = parse_qs(urlparse(url).query)
            value = str(qs.get(field, [""])[0])
        if "<b>" in value or "<i>" in value:
            return _resp(200, f"<html><body>{value}</body></html>")
        return dict(BASELINE)
    return requester


def test_validation_replays_stored_post_form_shape(fresh_db, program_id):
    engine = _engine(fresh_db, program_id)
    out = engine.scan(
        "xss", "https://example.com/login", param="uid", method="POST",
        body="uid=benign&passw=RealSecret123", input_location="query",
        baseline=dict(BASELINE), probes=_trigger_probes(), marker=MARKER,
        context="html")
    cid = out["candidate_id"]
    assert cid is not None
    stored = fresh_db.list_vuln_payloads(cid)
    assert stored
    for row in stored:
        shape = row["result"]["request"]
        assert shape["param"] == "uid" and shape["method"] == "POST"
        assert shape["input_location"] == "query"
        assert shape["body"] == "uid=benign&passw=test"
        assert "RealSecret123" not in json.dumps(row["result"])

    calls: list[dict] = []
    validator = ValidationEngine.for_program(fresh_db, program_id)
    res = validator.validate_candidate(
        cid, requester=_reflecting_requester(calls, "uid"), marker=MARKER)
    assert res["status"] == "confirmed" and res["reproduced"] is True
    assert calls and all(c["method"] == "POST" for c in calls)
    assert all("passw=test" in c["body"] for c in calls)
    assert all("RealSecret123" not in c["body"] for c in calls)
    assert any(f"<b>{MARKER}</b>" in unquote_plus(c["body"])
               or f"<i>{MARKER}</i>" in unquote_plus(c["body"])
               for c in calls)
    runs = fresh_db.list_validation_runs(res["validation_id"])
    assert runs and runs[0]["result"]["request"]["method"] == "POST"
    fresh_db.close()


def test_validation_replays_stored_json_shape(fresh_db, program_id):
    engine = _engine(fresh_db, program_id)
    template = json.dumps({"email": "a@b.c", "password": "RealSecret123"})
    out = engine.scan(
        "xss", "https://example.com/api/login", param="email",
        method="POST", body=template, input_location="json",
        baseline=dict(BASELINE), probes=_trigger_probes(), marker=MARKER,
        context="html")
    cid = out["candidate_id"]
    assert cid is not None
    stored = fresh_db.list_vuln_payloads(cid)
    assert stored
    shape = stored[0]["result"]["request"]
    assert shape["input_location"] == "json"
    assert json.loads(shape["body"]) == {"email": "a@b.c", "password": "test"}

    calls: list[dict] = []
    validator = ValidationEngine.for_program(fresh_db, program_id)
    res = validator.validate_candidate(
        cid, requester=_reflecting_requester(calls, "email"), marker=MARKER)
    assert res["status"] == "confirmed" and res["reproduced"] is True
    assert calls and all(c["method"] == "POST" for c in calls)
    assert all("RealSecret123" not in c["body"] for c in calls)
    assert any(f"<b>{MARKER}</b>" in unquote_plus(c["body"])
               or f"<i>{MARKER}</i>" in unquote_plus(c["body"])
               for c in calls)
    fresh_db.close()


def test_validation_shape_precedence_explicit_over_stored_over_legacy(
        fresh_db, program_id):
    engine = _engine(fresh_db, program_id)
    out = engine.scan(
        "xss", "https://example.com/login", param="uid", method="POST",
        body="uid=benign&passw=x", input_location="query",
        baseline=dict(BASELINE), probes=_trigger_probes(), marker=MARKER,
        context="html")
    cid = out["candidate_id"]
    candidate = fresh_db.get_vuln_candidate(program_id, cid)
    validator = ValidationEngine.for_program(fresh_db, program_id)

    # Stored shape is used when nothing is passed explicitly.
    calls: list[dict] = []
    result = validator._reproduce(
        candidate, requester=_reflecting_requester(calls, "uid"),
        marker=MARKER)
    assert result["request"]["method"] == "POST"
    assert result["request"]["param"] == "uid"
    assert calls and all(c["method"] == "POST" for c in calls)

    # Explicit kwargs win over the stored shape.
    calls = []
    result = validator._reproduce(
        candidate, requester=_reflecting_requester(calls, "other"),
        marker=MARKER, param="other", method="PUT",
        input_location="query", body="other=benign")
    assert result["request"] == {"param": "other", "method": "PUT",
                                  "input_location": "query",
                                  "body": "other=benign"}
    assert calls and all(c["method"] == "PUT" for c in calls)

    # A legacy candidate with no stored payloads replays as GET/no-param.
    legacy_id = fresh_db.record_vuln_candidate(
        program_id, "xss", location="https://example.com/legacy",
        rule="vuln.xss.candidate", confidence="low", status="candidate")
    legacy = fresh_db.get_vuln_candidate(program_id, legacy_id)
    calls = []
    result = validator._reproduce(
        legacy, requester=_reflecting_requester(calls, "q"), marker=MARKER)
    assert result["request"] == {"param": None, "method": "GET",
                                  "input_location": "query", "body": ""}
    assert calls and all(c["method"] == "GET" for c in calls)
    fresh_db.close()


def _login_requester(calls):
    """Altoro-shaped fake: OR-true uid -> 500 empty, anything else -> login."""
    def requester(method, url, body, headers):
        calls.append({"method": method, "url": url, "body": body or "",
                      "headers": dict(headers or {})})
        uid = str(parse_qs(body or "").get("uid", [""])[0])
        if "' OR '1'='1'" in uid:
            return _resp(500, "")
        return _resp(302, "", "https://example.com/login.jsp")
    return requester


def test_validation_replays_balanced_or_payload_from_stored_level(
        fresh_db, program_id):
    engine = _engine(fresh_db, program_id, payload_level="balanced")
    baseline = _resp(302, "", "https://example.com/login.jsp")
    probes = {
        "sqli_quote": dict(baseline),
        "sqli_or_true": _resp(500, ""),
        "sqli_or_false": dict(baseline),
        "negative_control": dict(baseline),
    }
    out = engine.scan("sqli", "https://example.com/doLogin", param="uid",
                      method="POST", body="uid=jsmith&passw=test",
                      baseline=baseline, probes=probes, marker=MARKER)
    cid = out["candidate_id"]
    assert cid is not None
    stored = fresh_db.list_vuln_payloads(cid)
    assert stored and all(
        row["result"]["request"]["payload_level"] == "balanced"
        for row in stored)

    calls: list[dict] = []
    validator = ValidationEngine.for_program(fresh_db, program_id)
    res = validator.validate_candidate(cid,
                                       requester=_login_requester(calls))
    assert res["reproduced"] is True and res["status"] == "confirmed"
    assert any("' OR '1'='1'" in unquote_plus(c["body"]) for c in calls)
    fresh_db.close()


def test_validation_upgrades_payloads_for_legacy_candidate_without_level(
        fresh_db, program_id):
    cid = fresh_db.record_vuln_candidate(
        program_id, "sqli", location="https://example.com/doLogin",
        rule="vuln.sqli.candidate", confidence="medium", status="candidate")
    fresh_db.record_vuln_payload(cid, "sqli_or_true", "unknown", {
        "triggered": True, "reason": "boolean_differential",
        "request": {"param": "uid", "method": "POST",
                    "input_location": "query", "body": "passw=test"}})
    calls: list[dict] = []
    validator = ValidationEngine.for_program(fresh_db, program_id)
    res = validator.validate_candidate(cid,
                                       requester=_login_requester(calls))
    assert res["reproduced"] is True and res["status"] == "confirmed"
    assert any("' OR '1'='1'" in unquote_plus(c["body"]) for c in calls)
    fresh_db.close()

