"""Regressions for the live-demo follow-up fixes.

Covers URL-vs-bare-host normalization in the scope/authorization gates,
exact-target prioritisation under ``--limit``, Altoro-style SQLi detection
(OR-comment boolean pair adjudicated on status/location, quote probe firing
on a 5xx status, redirects not followed), and candidate->finding validation
replaying the stored POST/form/JSON request shape.
"""

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlparse

from scanner.core.scope import ProgramScope, Scope, host_of, path_of, resolve_scope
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


# ---- detection-pipeline gaps: scope inheritance, dedupe, form targets --------

def test_resolve_scope_precedence_explicit_rules_config_empty():
    explicit = Scope(allow=["explicit.example"], exclude=[])
    rules = [{"kind": "allow", "target_type": "domain",
              "value": "rules.example"}]
    cfg = {"scope": {"allow": ["cfg.example"], "exclude": []}}
    assert resolve_scope(rules, cfg, explicit) is explicit
    from_rules = resolve_scope(rules, cfg)
    assert from_rules.is_in_scope("rules.example")
    assert not from_rules.is_in_scope("cfg.example")
    from_cfg = resolve_scope([], cfg)
    assert from_cfg.is_in_scope("cfg.example")
    assert not resolve_scope([], {}).is_in_scope("cfg.example")
    assert not resolve_scope(None, None).is_in_scope("anything.example")


def test_engines_inherit_config_and_explicit_scope(fresh_db):
    pid = fresh_db.create_program("noscope")
    cfg = {"vuln": {"request_delay": 0},
           "scope": {"allow": ["example.com"], "exclude": []}}
    engine = VulnResearchEngine.for_program(fresh_db, pid, cfg)
    assert engine.scope.is_in_scope("example.com")
    explicit = Scope(allow=["explicit.example"], exclude=[])
    validator = ValidationEngine.for_program(fresh_db, pid, cfg, scope=explicit)
    assert validator.scope is explicit
    assert validator._vuln().scope is explicit
    fresh_db.close()


def test_or_pair_payloads_available_at_safe_level(fresh_db, program_id):
    engine = _engine(fresh_db, program_id)
    ids = {p["id"] for p in engine._payloads("sqli", "unknown", "safe", MARKER)}
    assert {"sqli_or_true", "sqli_or_false"} <= ids
    fresh_db.close()


def _intel(db, pid, name, endpoint, **kw):
    return db.record_parameter_intel(
        pid, name, kw.pop("location", "query"), endpoint,
        kw.pop("method", "GET"), kw.pop("datatype", "string"),
        kw.pop("risk", "medium"), kw.pop("category", "other"),
        kw.pop("source", "test"), kw.pop("value_sample", ""), None, None)


def test_audit_discovered_dedupes_by_path_and_prioritizes_risk(fresh_db,
                                                              program_id):
    for i in range(30):
        _intel(fresh_db, program_id, "content",
               f"https://example.com/index.jsp?content=p{i}")
    _intel(fresh_db, program_id, "uid", "https://example.com/doLogin",
           location="body", method="POST", risk="high", category="user_id")
    _intel(fresh_db, program_id, "q", "https://evil.net/x", risk="high")
    calls: list[str] = []

    def requester(method, url, body, headers):
        calls.append(url)
        return _resp(200, "clean")

    engine = _engine(fresh_db, program_id)
    out = engine.audit_discovered(classes=("sqli",), limit=1,
                                  requester=requester)
    assert out["discovered"] == 1
    assert out["results"][0]["location"] == "https://example.com/doLogin"

    out = engine.audit_discovered(classes=("sqli",), limit=10,
                                  requester=requester)
    assert out["discovered"] == 2  # uid + one deduped index.jsp content
    assert out["skipped"] >= 1  # evil.net out of scope
    assert all("evil.net" not in u for u in calls)
    fresh_db.close()


def test_form_action_method_and_body_template_propagate(fresh_db, program_id):
    from scanner.platform.vuln.vuln_lifecycle import CandidateDiscovery

    job = fresh_db.create_crawl_job(program_id, "https://example.com/login.jsp")
    url_id = fresh_db.record_crawl_url(
        job, "https://example.com/login.jsp", method="GET")
    fresh_db.record_crawl_form(url_id, "doLogin", "POST", fields=[
        {"name": "uid", "value": ""}, {"name": "passw", "value": ""},
        {"name": "btnSubmit", "value": "Login"}])
    fresh_db.record_crawl_param(url_id, "uid", "body", "")

    candidates = [c for c in CandidateDiscovery(fresh_db, program_id)
                  .iter_parameters() if c.name == "uid"]
    assert candidates
    cand = candidates[0]
    assert cand.endpoint == "https://example.com/doLogin"
    assert cand.method == "POST"
    assert cand.location == "body"
    body_qs = parse_qs(cand.body_template)
    assert body_qs["btnSubmit"] == ["Login"]
    assert body_qs["passw"] == ["test"]

    captured: list[dict] = []

    def fake_audit(location, **kwargs):
        captured.append({"location": location, **kwargs})
        return {"location": location, "candidates": []}

    engine = _engine(fresh_db, program_id)
    engine.audit = fake_audit
    out = engine.audit_discovered(classes=("sqli",), limit=10)
    assert out["discovered"] == 1
    call = captured[0]
    assert call["location"] == "https://example.com/doLogin"
    assert call["method"] == "POST"
    assert call["input_location"] == "body"
    assert "passw=test" in call["body"] and "btnSubmit=Login" in call["body"]
    fresh_db.close()


def test_param_intel_collect_skips_url_named_js_junk(fresh_db, program_id):
    from scanner.platform.intel.param_intel import ParameterIntelligenceEngine

    job = fresh_db.create_crawl_job(program_id, "https://example.com/")
    fresh_db.record_crawl_url(
        job, "https://example.com/x?https%3A%2F%2Fevil.example%2F=1&q=ok")
    ParameterIntelligenceEngine.for_program(fresh_db, program_id).collect()
    names = [r["name"] for r in fresh_db.list_parameter_intel(program_id)]
    assert "q" in names
    assert all("://" not in name for name in names)
    fresh_db.close()


def test_crawl_scheme_fallback_to_http_and_cache(fresh_db, program_id, tmp_path):
    from scanner.platform.crawl.engine import CrawlEngine

    scope = ProgramScope.from_rules(fresh_db.list_scope_rules(program_id))
    engine = CrawlEngine(db=fresh_db, program_id=program_id, scope=scope,
                         cfg={"audit_log": str(tmp_path / "audit.jsonl")})
    probes: list[str] = []

    async def unreachable(timeout, cookies, storage_state, url, headers=None):
        probes.append(url)
        return None

    engine._get_raw_client = unreachable
    cache: dict[str, str] = {}
    url = "https://example.com/login.jsp?content=personal.htm"
    out = asyncio.run(engine._resolve_scheme(url, 1.0, cache))
    assert out == "http://example.com/login.jsp?content=personal.htm"
    out2 = asyncio.run(engine._resolve_scheme(url, 1.0, cache))
    assert out2 == out
    assert len(probes) == 1  # cached per host

    async def reachable(timeout, cookies, storage_state, url, headers=None):
        return object()

    engine._get_raw_client = reachable
    assert asyncio.run(engine._resolve_scheme(
        "https://example.com/a", 1.0, {})) == "https://example.com/a"
    assert asyncio.run(engine._resolve_scheme(
        "http://example.com/a", 1.0, {})) == "http://example.com/a"
    fresh_db.close()


def test_crawl_drains_queue_at_max_pages_without_hanging(fresh_db, program_id,
                                                        tmp_path):
    import httpx

    from scanner.platform.crawl.engine import CrawlEngine

    links = "".join(f'<a href="/p{i}">x</a>' for i in range(30))
    html = f"<html><body>{links}</body></html>"

    def handler(request):
        return httpx.Response(200, text=html,
                              headers={"content-type": "text/html"})

    engine = CrawlEngine.for_program(
        fresh_db, program_id,
        cfg={"crawl_concurrency": 1, "crawl_respect_robots": False,
             "audit_log": str(tmp_path / "audit.jsonl")},
        transport=httpx.MockTransport(handler))
    result = asyncio.run(asyncio.wait_for(
        engine.crawl("https://example.com/", max_pages=2), timeout=20))
    assert result["pages"] >= 1
    fresh_db.close()


def test_active_confirm_auto_validates_and_promotes(monkeypatch, fresh_db,
                                                   program_id):
    from scanner.platform.vuln.vuln_research import VulnResearchEngine as VRE
    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import MODULES, active_confirm

    engine = _engine(fresh_db, program_id)
    out = engine.scan(
        "xss", "https://example.com/login", param="uid", method="POST",
        body="uid=benign&passw=x", input_location="query",
        baseline=dict(BASELINE), probes=_trigger_probes(), marker=MARKER,
        context="html")
    cid = out["candidate_id"]
    assert cid is not None

    specs = {m.name: m for m in MODULES}
    assert specs["active_confirm"].dependencies == ["crawl", "parameters"]

    def fake_audit_discovered(self, limit=100, **kwargs):
        return {"discovered": 1, "skipped": 0,
                "results": [{"candidates": [{"candidate_id": cid}]}]}

    seen: dict = {}

    def fake_validate(self, candidate_id, **kwargs):
        seen["candidate_id"] = candidate_id
        seen["in_scope"] = self.scope.is_in_scope("example.com")
        return {"finding_id": 4242}

    monkeypatch.setattr(VRE, "audit_discovered", fake_audit_discovered)
    monkeypatch.setattr(ValidationEngine, "validate_candidate", fake_validate)
    scope = Scope(allow=["example.com"], exclude=[])
    ctx = WorkflowContext(db=fresh_db, program_id=program_id,
                          root="example.com", cfg_dict={"settings": {}},
                          scope=scope, audit=None, metrics=None, fpdb=None)
    result = asyncio.run(active_confirm(ctx))
    assert result["validated"] == 1
    assert result["promoted"] == 1
    assert seen["candidate_id"] == cid
    assert seen["in_scope"] is True
    fresh_db.close()


def test_full_preset_includes_detection_pipeline_modules():
    from scanner.cli.catalog import preset

    full = preset("full")
    assert full is not None
    assert {"recon", "crawl", "parameters", "research", "active_confirm",
            "validate", "report"} <= set(full.modules)


def test_default_requester_transport_failure_degrades_to_no_signal(
        fresh_db, program_id, monkeypatch):
    import urllib.error
    import urllib.request

    class _DeadOpener:
        def open(self, req, timeout=None):
            raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(urllib.request, "build_opener",
                        lambda *a, **k: _DeadOpener())
    engine = _engine(fresh_db, program_id)
    probe = engine._default_requester("GET", "https://example.com/x?q=1",
                                      "", {})
    assert probe["status"] == 0
    assert probe["error"] == "transport_failure"
    out = engine.scan("sqli", "https://example.com/login", param="q")
    assert out["candidate_id"] is None
    assert out["triggered"] == 0
    fresh_db.close()

