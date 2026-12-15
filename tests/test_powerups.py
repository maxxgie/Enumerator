"""Tests for the all-sectors powerup tranche (role-matrix first)."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from scanner.core.db import AuthProfile
from scanner.platform.vuln.role_matrix import (
    Identity,
    RoleMatrixEngine,
    identities_for_program,
    role_rank,
)

pytestmark = pytest.mark.db


def _handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    cookie = request.headers.get("cookie", "")
    role = "admin" if "role=admin" in cookie else (
        "user" if "role=user" in cookie else "anon")
    user = "alice" if "user=alice" in cookie else (
        "bob" if "user=bob" in cookie else "")
    if path == "/admin":
        if role == "anon":
            return httpx.Response(401, json={"error": "unauthorized"})
        # BUG (vertical): plain users also reach the admin payload.
        return httpx.Response(200, json={"admin": True, "data": "secret"})
    if path == "/api/users/1/profile":
        if role == "anon":
            return httpx.Response(401, json={"error": "unauthorized"})
        # BUG (horizontal): bob receives alice's profile.
        return httpx.Response(200, json={"user": "alice",
                                         "email": "alice@example.com"})
    if path == "/api/me":
        # BUG: anonymous access succeeds on an auth-required endpoint.
        return httpx.Response(200, json={"me": True})
    if path == "/api/public":
        return httpx.Response(200, json={"public": True})
    return httpx.Response(404, json={"error": "not found"})


def _identities():
    return [
        Identity("root", "admin", "root", {"role": "admin"}),
        Identity("alice", "user", "alice",
                 {"role": "user", "user": "alice"}),
        Identity("bob", "user", "bob", {"role": "user", "user": "bob"}),
    ]


SPECS = [
    {"url": "https://app.example.com/admin", "owner_role": "admin"},
    {"url": "https://app.example.com/api/users/1/profile",
     "owner_user": "alice"},
    {"url": "https://app.example.com/api/me", "auth_required": True},
    {"url": "https://app.example.com/api/public"},
]


def test_role_rank_ordering():
    assert role_rank("anon") < role_rank("user") < role_rank("admin")
    assert role_rank("superadmin") == role_rank("owner") == 4


def test_role_matrix_classifies_and_records(fresh_db, program_id):
    sid = fresh_db.record_scan(0, {"total": 1}, "2026-01-01T00:00:00Z",
                               program_id=program_id)
    engine = RoleMatrixEngine(
        fresh_db, program_id, transport=httpx.MockTransport(_handler),
        identities=_identities(), scan_id=sid)
    out = engine.run_matrix(SPECS)
    kinds = {(i["kind"], i["identity"]) for i in out["issues"]}
    assert ("vertical_privilege", "alice") in kinds
    assert ("vertical_privilege", "bob") in kinds
    assert ("horizontal_access", "bob") in kinds
    assert ("authentication_missing", "anon") in kinds
    assert out["by_kind"]["vertical_privilege"] == 2
    # public endpoint produced no issues
    assert not [i for i in out["issues"] if "public" in i["url"]]
    # every identity run recorded as a mutation: 4 endpoints x 4 identities
    muts = fresh_db.list_mutations(program_id, limit=100)
    assert len([m for m in muts if m["kind"] == "role_matrix"]) == 16
    findings = fresh_db.list_findings(limit=100)
    assert len(findings) >= 4
    assert all(f["status"] == "needs_manual_verification"
               for f in findings[:4])


def test_role_matrix_plan_sends_nothing(fresh_db, program_id):
    calls = []

    def counting(request):
        calls.append(request)
        return _handler(request)

    engine = RoleMatrixEngine(
        fresh_db, program_id, transport=httpx.MockTransport(counting),
        identities=_identities())
    plan = engine.plan(SPECS)
    assert plan["runs"] == 16
    assert calls == []


def test_identities_for_program_from_saved_sessions(fresh_db, program_id):
    with fresh_db.session() as s:
        prof = AuthProfile(program_id=program_id, name="alice-prof",
                           role="user", user_ref="alice")
        s.add(prof)
        s.commit()
        pid_profile = prof.id
    fresh_db.save_session_state(pid_profile, cookies={"session": "abc"},
                                headers={"X-Test": "1"}, is_valid=True)
    fresh_db.save_session_state(pid_profile, cookies={"session": "abc"},
                                headers={"X-Test": "1"}, is_valid=False)
    assert identities_for_program(fresh_db, program_id) == []
    fresh_db.save_session_state(pid_profile, cookies={"session": "abc"},
                                headers={"X-Test": "1"}, is_valid=True)
    got = identities_for_program(fresh_db, program_id)
    assert len(got) == 1
    assert got[0].name == "alice-prof" and got[0].cookies == {"session": "abc"}


def test_role_matrix_workflow_gate_and_registration(fresh_db, program_id):
    from scanner.workflow.workflows import MODULES, role_matrix

    spec = next(m for m in MODULES if m.name == "role_matrix")
    assert spec.dependencies == ["research", "deep_assessment"]
    ctx = SimpleNamespace(db=fresh_db, program_id=program_id, cfg_dict={})
    out = asyncio.run(role_matrix(ctx))
    assert out["skipped"] is True and "plan" in out


def test_role_matrix_cli_plan(fresh_db, program_id, tmp_path):
    from click.testing import CliRunner

    from scanner.cli.research_cli import research

    fresh_db.close()
    db_path = str(tmp_path / "cli.db")
    # fresh_db was a copy; rebuild the same-shaped file via the fixture db
    # by re-opening the copy the fixture created is complex, so use a new
    # templated database through conftest helper instead.
    from conftest import make_database

    db = make_database(db_path)
    pid = db.create_program("p")
    db.close()
    result = CliRunner().invoke(
        research, ["role-matrix", "--program", str(pid), "--db", db_path])
    assert result.exit_code == 0, result.output
    assert "nothing sent" in result.output


# ---------------------------------------------------------------------------
# 1b. Browser crawl HAR -> endpoints
# ---------------------------------------------------------------------------

def _har():
    return {"log": {"entries": [
        {"request": {"method": "GET",
                     "url": "https://app.example.com/api/orders?limit=5&cursor=x",
                     "headers": [{"name": "Accept", "value": "application/json"},
                                 {"name": "Cookie", "value": "session=SECRET"}]},
         "response": {"status": 200, "content": {"mimeType": "application/json"}},
         "time": 42},
        {"request": {"method": "POST",
                     "url": "https://app.example.com/api/checkout",
                     "headers": [],
                     "postData": {"text": "{\"amount\": 10, \"coupon\": \"X\"}"}},
         "response": {"status": 201, "content": {"mimeType": "application/json"}}},
        {"request": {"method": "GET",
                     "url": "https://app.example.com/static/app.js",
                     "headers": []},
         "response": {"status": 200, "content": {"mimeType": "text/javascript"}}},
        {"request": {"method": "GET", "url": "https://cdn.other.net/lib.js",
                     "headers": []},
         "response": {"status": 200, "content": {"mimeType": "text/javascript"}}},
    ]}}


def test_parse_har_normalizes_and_redacts():
    from scanner.platform.ops.browser_crawl import parse_har

    recs = parse_har(_har())
    orders = next(r for r in recs if r["path"] == "/api/orders")
    assert orders["params"] == ["cursor", "limit"]
    assert orders["has_auth_header"] is True
    assert "session=SECRET" not in str(recs)
    checkout = next(r for r in recs if r["path"] == "/api/checkout")
    assert checkout["params"] == ["amount", "coupon"]
    assert next(r for r in recs
                if r["path"] == "/static/app.js")["is_static"]


def test_browser_crawl_ingests_endpoints_with_fake_driver(fresh_db, program_id):
    from scanner.platform.ops.browser_crawl import BrowserCrawlEngine

    class FakeDriver:
        def __init__(self):
            self.requests = [
                {"url": "https://app.example.com/api/orders?limit=5",
                 "method": "GET", "headers": {"Accept": "application/json"}},
                {"url": "https://app.example.com/static/app.js",
                 "method": "GET", "headers": {}},
                {"url": "https://other.net/steal.js",
                 "method": "GET", "headers": {}},
            ]

        def navigate(self, url):
            return {"url": url, "status": 200, "headers": {}, "body": ""}

        def dom(self):
            return ('<html><a href="/dashboard">d</a>'
                    '<a href="https://x.io/">x</a></html>')

        def close(self):
            pass

    engine = BrowserCrawlEngine.for_program(fresh_db, program_id)
    out = engine.crawl(["https://app.example.com/"], max_pages=3,
                       driver=FakeDriver())
    assert out["endpoints"] == 1 and out["static_assets"] == 1
    eps = fresh_db.list_endpoints(program_id)
    assert len(eps) == 1
    ep = eps[0]
    assert ep.get("method") == "GET"
    assert "/api/orders" in str(ep)
    assert "limit" in str(ep)


def test_browser_workflow_registered_and_gated(fresh_db, program_id):
    from scanner.workflow.workflows import MODULES, browser_crawl

    spec = next(m for m in MODULES if m.name == "browser")
    assert spec.dependencies == ["crawl"]
    ctx = SimpleNamespace(db=fresh_db, program_id=program_id,
                          cfg_dict={"seed_urls": ["https://app.example.com/"]})
    out = asyncio.run(browser_crawl(ctx))
    assert out["skipped"] is True and out["reason"] == "not authorized"


# ---------------------------------------------------------------------------
# 1c. JS deep analysis
# ---------------------------------------------------------------------------

JS_DEEP = """
fetch("/api/orders", {method: "POST", body: JSON.stringify({amount: 1, coupon: "X"})});
axios.put("/api/users/" + id, {name: "n", role: "user"});
axios.get("/api/search", {params: {q: "x", page: 2}});
fetch(`/api/users/${userId}/posts`);
const t = location.hash;
el.innerHTML = t;
const safe = location.search;
el2.innerHTML = DOMPurify.sanitize(safe);
const routes = [{path: "/admin/panel"}, {path: "/login"}];
const sock = new WebSocket("wss://example.com/live");
"""


def test_js_deep_fetch_calls_methods_and_params():
    from scanner.platform.intel.js_deep import extract_fetch_calls

    calls = extract_fetch_calls(JS_DEEP, "https://example.com/app.js")
    by_url = {}
    for call in calls:
        by_url.setdefault(call["url"], []).append(call)
    orders = by_url["https://example.com/api/orders"][0]
    assert orders["method"] == "POST"
    assert orders["params"] == ["amount", "coupon"]
    search = by_url["https://example.com/api/search"][0]
    assert search["method"] == "GET" and search["params"] == ["page", "q"]
    templated = next(c for c in calls if "${userId}" in c["url"])
    assert templated["params"] == ["userId"]
    assert any(c["kind"] == "route" and c["url"].endswith("/admin/panel")
               for c in calls)
    assert any(c["kind"] == "websocket" for c in calls)


def test_js_deep_dom_flows_wire_source_to_sink_only_when_unsanitized():
    from scanner.platform.intel.js_deep import analyze_js_body

    out = analyze_js_body(JS_DEEP, "https://example.com/app.js")
    flows = out["dom_flows"]
    assert len(flows) == 1
    assert flows[0]["source"] == "location.hash"
    assert flows[0]["sink"] == "innerHTML"
    # Source map reference still detected by the deep analyzer.
    body = JS_DEEP + "\n//# sourceMappingURL=app.js.map\n"
    out2 = analyze_js_body(body, "https://example.com/app.js")
    assert out2["source_map"]["url"] == "app.js.map"


def test_js_deep_integration_stores_endpoints_and_dom_findings(
        fresh_db, program_id):
    from scanner.platform.intel.js_intel import JsAnalyzer

    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    job_id = fresh_db.create_crawl_job(program_id, "https://example.com/")
    fresh_db.record_crawl_url(job_id, "https://example.com/app.js",
                              status=200,
                              content_type="application/javascript")
    engine = JsAnalyzer.for_program(
        fresh_db, program_id, {"egress_guard": False},
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text=JS_DEEP)))
    out = asyncio.run(engine.collect_job(job_id))
    assert out["files"] == 1 and out["dom_findings"] > 0
    endpoints = fresh_db.list_js_endpoints(program_id)
    orders = [e for e in endpoints if e["url"].endswith("/api/orders")]
    assert orders and orders[0]["method"] == "POST"
    assert orders[0]["params"] == ["amount", "coupon"]
    dom = fresh_db.list_js_dom_findings(program_id)
    assert any(d["type"] == "flow" and "location.hash" in d["name"]
               for d in dom)
    flows = fresh_db.list_js_dom_findings(program_id, type="flow")
    assert len(flows) == 1


# ---------------------------------------------------------------------------
# 1d. OpenAPI contract drift
# ---------------------------------------------------------------------------

def test_api_drift_pure_compare_templates_and_methods():
    from scanner.platform.vuln.api_drift import compare, path_template

    assert path_template("/users/41/posts?x=1") == "/users/{}/posts"
    assert path_template("https://api.example.com/a/${id}/b") == "/a/{}/b"
    declared = [
        {"method": "GET", "path": "/users/{id}", "template": "/users/{}",
         "params": ["verbose"], "source": "openapi", "auth": "bearer"},
        {"method": "DELETE", "path": "/legacy", "template": "/legacy",
         "params": [], "source": "openapi", "auth": "bearer"},
    ]
    observed = [
        {"method": "GET", "path": "/users/41", "template": "/users/{}",
         "params": ["verbose", "debug"], "source": "crawl", "auth": "bearer"},
        {"method": "GET", "path": "/legacy", "template": "/legacy",
         "params": [], "source": "js", "auth": "unknown"},
        {"method": "POST", "path": "/admin/impersonate",
         "template": "/admin/impersonate", "params": [], "source": "browser-har",
         "auth": "none"},
    ]
    out = compare(declared, observed)
    assert out["counts"]["matched"] == 1
    assert out["matched"][0]["undocumented_params"] == ["debug"]
    assert {u["path"] for u in out["undocumented"]} == {
        "/admin/impersonate", "/legacy"}
    assert out["counts"]["declared_not_observed"] == 1
    assert out["method_drift"][0]["template"] == "/legacy"


def test_api_drift_engine_end_to_end(fresh_db, program_id, tmp_path):
    from scanner.platform.vuln.api_drift import ApiDriftEngine
    from scanner.platform.vuln.api_testing import ApiTestingEngine

    spec = {
        "openapi": "3.0.0",
        "info": {"title": "t", "version": "1"},
        "servers": [{"url": "https://api.example.com"}],
        "paths": {
            "/users/{id}": {"get": {
                "operationId": "getUser",
                "parameters": [{"name": "verbose", "in": "query",
                                "schema": {"type": "boolean"}}],
                "responses": {"200": {"description": "ok"}}}},
            "/gone": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    ApiTestingEngine.for_program(fresh_db, program_id, {}).import_spec(
        str(spec_path))
    fresh_db.add_api_endpoint(
        program_id, "GET", "https://api.example.com/users/41?verbose=1&debug=1",
        params=[{"name": "verbose", "location": "query", "required": False,
                 "type": "string"},
                {"name": "debug", "location": "query", "required": False,
                 "type": "string"}],
        source="crawl")
    fresh_db.add_endpoint(program_id, "GET", "/internal/metrics",
                          params=[], source="browser-har")

    out = ApiDriftEngine.for_program(fresh_db, program_id).report(record=True)
    assert out["counts"]["undocumented"] >= 1
    assert any(m["undocumented_params"] == ["debug"] for m in out["matched"])
    assert out["declared_not_observed"]
    recs = fresh_db.list_recommendations(program_id, status="open")
    assert any("Undocumented endpoint" in r["recommendation"] for r in recs)
    assert any("absent from the API spec" in r["recommendation"] for r in recs)


# ---------------------------------------------------------------------------
# 1e. Blind confirmation: time-based dialects, OOB callbacks, race burst
# ---------------------------------------------------------------------------

def _vuln_engine(fresh_db, program_id, **extra):
    from scanner.platform.vuln.vuln_research import VulnResearchEngine

    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    cfg = {"vuln": {"request_delay": 0, "payload_level": "balanced",
                    "time_threshold": 2, "time_repeats": 2, "time_delay": 3,
                    **extra}}
    return VulnResearchEngine.for_program(fresh_db, program_id, cfg)


def test_time_payloads_cover_pg_and_mssql_dialects(fresh_db, program_id):
    engine = _vuln_engine(fresh_db, program_id)
    payloads = engine._payloads("sqli", "unknown", "balanced", "kiloTest")
    by_id = {p["id"]: p["value"] for p in payloads}
    assert "SLEEP(3" in by_id["sqli_time"]
    assert "pg_sleep(3)" in by_id["sqli_time_pg"]
    assert "WAITFOR DELAY '0:0:3'" in by_id["sqli_time_mssql"]


def test_time_oracle_live_requester_repeats_baseline(fresh_db, program_id):
    engine = _vuln_engine(fresh_db, program_id)
    seen: list[str] = []

    def requester(method, url, body, headers):
        seen.append(url)
        slow = any(s in url for s in ("SLEEP", "pg_sleep", "WAITFOR"))
        return {"status": 200, "body": "welcome", "body_size": 7,
                "elapsed_ms": 3100 if slow else 15}

    out = engine.scan("sqli", "https://example.com/q", param="q",
                      requester=requester, marker="kiloTest")
    assert out["candidate_id"] is not None
    joined = " ".join(seen)
    assert "pg_sleep" in joined and "WAITFOR" in joined
    # Baseline sampled repeatedly (time_repeats=2) before any probe.
    assert seen[0] == seen[1] and "SLEEP" not in seen[0]


def test_oob_callback_hit_confirms_ssrf(fresh_db, program_id):
    hits = {"kiloTest-ssrfoob"}
    engine = _vuln_engine(
        fresh_db, program_id, oob_enabled=True,
        oob_callback="oob.example.com",
        oob_checker=lambda token: token in hits)
    out = engine.scan("ssrf", "https://example.com/fetch", param="u",
                      baseline={"status": 200, "body": "ok", "body_size": 2},
                      probes={"ssrf_marker": {"status": 200, "body": "ok",
                                              "body_size": 2},
                              "ssrf_proto": {"status": 200, "body": "ok",
                                             "body_size": 2},
                              "negative_control": {"status": 200, "body": "ok",
                                                   "body_size": 2}},
                      marker="kiloTest")
    assert out["candidate_id"] is not None
    reasons = {r["reason"] for c in [out] for r in
               c.get("probes", [])} if "probes" in out else set()
    assert "oob_callback_received" in reasons or out["status"] == "candidate"


def test_oob_callback_absent_does_not_confirm(fresh_db, program_id):
    engine = _vuln_engine(
        fresh_db, program_id, oob_enabled=True,
        oob_callback="oob.example.com",
        oob_checker=lambda token: False)
    out = engine.scan("ssrf", "https://example.com/fetch", param="u",
                      baseline={"status": 200, "body": "ok", "body_size": 2},
                      probes={"ssrf_marker": {"status": 200, "body": "ok",
                                              "body_size": 2},
                              "negative_control": {"status": 200, "body": "ok",
                                                   "body_size": 2}},
                      marker="kiloTest")
    assert out["candidate_id"] is None


def test_race_burst_synchronized(fresh_db, program_id):
    from scanner.platform.business_logic.engine import (
        Endpoint,
        Parameter,
        ParamType,
        RaceConditionTester,
    )

    arrivals: list[float] = []

    class Transport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            arrivals.append(asyncio.get_event_loop().time())
            return httpx.Response(200, text="ok", request=request)

    endpoint = Endpoint(
        path="/transfer", method="POST",
        parameters=[Parameter(name="amount", param_type=ParamType.FLOAT)])
    tester = RaceConditionTester(max_concurrent=5, timeout=5.0)
    client = httpx.AsyncClient(transport=Transport())
    try:
        result = asyncio.run(tester.test_endpoint(
            client, endpoint, {"amount": 10}, num_requests=5))
    finally:
        asyncio.run(client.aclose())
    assert result.evidence["synchronized"] is True
    assert len(result.responses) == 5
    assert result.evidence["burst_window_ms"] < 1000


# ---------------------------------------------------------------------------
# 2a. Free passive sources
# ---------------------------------------------------------------------------

def test_passive_parsers():
    from scanner.discovery.discovery import (
        hosts_from_urls,
        parse_commoncrawl,
        parse_urlscan,
        parse_wayback_cdx,
    )

    wb = parse_wayback_cdx(
        "https://example.com/old?a=1\nhttps://other.net/x\n"
        "https://app.example.com/api/v1?id=2\n", "example.com")
    assert wb == ["https://example.com/old?a=1",
                  "https://app.example.com/api/v1?id=2"]
    us = parse_urlscan({"results": [
        {"page": {"url": "https://example.com/landing"},
         "task": {"url": "https://example.com/landing2"}},
        {"page": {"url": "https://evil.net/phish"}}]}, "example.com")
    assert us == ["https://example.com/landing",
                  "https://example.com/landing2"]
    cc = parse_commoncrawl(
        '{"url": "https://example.com/a"}\nnot-json\n'
        '{"url": "https://other.net/b"}\n', "example.com")
    assert cc == ["https://example.com/a"]
    assert hosts_from_urls(wb, "example.com") == {"app.example.com"}


def test_passive_engine_collects_and_stores(fresh_db, program_id):
    from scanner.platform.intel.passive_sources import PassiveSourceEngine

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "web.archive.org":
            return httpx.Response(200, text=(
                "https://example.com/retired?debug=1\n"
                "https://example.com/retired?debug=1\n"
                "https://other.net/skip\n"))
        if host == "urlscan.io":
            return httpx.Response(200, json={"results": [
                {"page": {"url": "https://app.example.com/promo"},
                 "task": {"url": "https://example.com/promo2"}}]})
        if host == "index.commoncrawl.org":
            if request.url.path.endswith("collinfo.json"):
                return httpx.Response(200, json=[{"id": "CC-MAIN-2025-01"}])
            return httpx.Response(200, text=(
                '{"url": "https://example.com/archived"}\n'))
        return httpx.Response(404, text="no")

    engine = PassiveSourceEngine.for_program(fresh_db, program_id, {})
    out = asyncio.run(engine.collect_async(
        "example.com", transport=httpx.MockTransport(handler)))
    assert out["sources"]["wayback"]["stored"] == 1
    assert out["sources"]["urlscan"]["stored"] == 2
    assert out["sources"]["commoncrawl"]["stored"] == 1
    assert out["stored"] == 4
    assert "app.example.com" in out["hosts"]
    eps = fresh_db.list_endpoints(program_id)
    assert len(eps) == 4
    assert all(e["source"].startswith("passive-") for e in eps)


# ---------------------------------------------------------------------------
# 2b. Cloud storage exposure
# ---------------------------------------------------------------------------

def test_cloud_parse_and_probe_urls():
    from scanner.platform.vuln.cloud_storage import (
        candidate_from_bucket_spec,
        classify_probe,
        parse_storage_url,
        probe_urls,
    )

    p = parse_storage_url("https://myb.s3.eu-west-1.amazonaws.com/a/b")
    assert p == {"provider": "aws", "bucket": "myb",
                 "region": "eu-west-1", "prefix": "a/b"}
    p = parse_storage_url("https://s3.ap-south-1.amazonaws.com/other/o")
    assert p["bucket"] == "other" and p["region"] == "ap-south-1"
    p = parse_storage_url("https://acct.blob.core.windows.net/media/img")
    assert p["provider"] == "azure" and p["account"] == "acct"
    assert p["container"] == "media"
    p = parse_storage_url("https://storage.googleapis.com/gbkt/x")
    assert p == {"provider": "gcs", "bucket": "gbkt", "prefix": "x"}
    assert parse_storage_url("https://example.com/x") is None

    urls = [pr["url"] for pr in probe_urls(
        {"provider": "aws", "bucket": "b", "region": "us-east-2"})]
    assert urls[0] == "https://b.s3.us-east-2.amazonaws.com/?list-type=2"
    assert urls[1] == "https://s3.us-east-2.amazonaws.com/b"
    assert probe_urls({"provider": "azure", "account": "a",
                       "container": ""}) == []

    assert classify_probe(200, "<ListBucketResult><Contents><Key>k</Key>"
                        "</Contents></ListBucketResult>") == "public_listing"
    assert classify_probe(200, "<ListBucketResult/>") == "public_empty_listing"
    assert classify_probe(200, '{"kind": "storage#objects", "items": []}') \
        == "public_listing"
    assert classify_probe(403, "<Code>AccessDenied</Code>") == "exists_private"
    assert classify_probe(404, "<Code>NoSuchBucket</Code>") == "not_found"
    assert classify_probe(200, "hello") == "unknown_200"

    assert candidate_from_bucket_spec("aws:bb:eu-west-1")["url"] \
        == "https://bb.s3.eu-west-1.amazonaws.com/"
    assert candidate_from_bucket_spec("azure:acc/cont")["url"] \
        == "https://acc.blob.core.windows.net/cont"
    assert candidate_from_bucket_spec("gcs:gb")["url"] \
        == "https://storage.googleapis.com/gb"
    assert candidate_from_bucket_spec("nonsense") is None


def test_cloud_engine_probes_aws_public_and_gcs_private(fresh_db, program_id):
    from scanner.platform.vuln.cloud_storage import CloudStorageEngine

    fresh_db.add_scope_rule(program_id, "allow", "domain", "amazonaws.com")
    fresh_db.add_scope_rule(program_id, "allow", "domain", "googleapis.com")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "__nonexistent__" in url:
            return httpx.Response(404)
        if "list-type=2" in url:
            return httpx.Response(200, text=(
                "<ListBucketResult><Contents><Key>secret.txt</Key>"
                "</Contents></ListBucketResult>"))
        if request.url.host == "storage.googleapis.com":
            return httpx.Response(403, text="Forbidden")
        if request.url.host == "s3.amazonaws.com" or \
                request.url.host.startswith("s3."):
            return httpx.Response(200, text=(
                "<ListBucketResult><Contents><Key>k</Key>"
                "</Contents></ListBucketResult>"))
        return httpx.Response(404)

    engine = CloudStorageEngine.for_program(
        fresh_db, program_id, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    res = asyncio.run(engine.check(
        {"url": "https://pubb.s3.us-east-1.amazonaws.com/",
         "source": "test"}))
    assert res["status"] == "exposed"
    assert res["exposure"] == "public_listing"
    kinds = {p["kind"]: p["classification"] for p in res["probes"]}
    assert kinds["s3_list_v2"] == "public_listing"

    res = asyncio.run(engine.check(
        {"url": "https://storage.googleapis.com/privb", "source": "test"}))
    assert res["status"] == "clear"
    classes = {p["classification"] for p in res["probes"]}
    assert classes == {"exists_private"}


def test_cloud_leaked_credential_report(fresh_db, program_id):
    from scanner.platform.vuln.cloud_storage import CloudStorageEngine

    js_id = fresh_db.add_js_file(program_id, "https://example.com/app.js",
                                 "a" * 64, 1234)
    fresh_db.record_js_secret(program_id, js_id, "aws_secret_access_key",
                              "h1", "AKIA****", evidence={
                                  "url": "https://example.com/app.js"})
    fresh_db.record_js_secret(program_id, js_id, "stripe_key", "h2",
                              "sk__****")
    fresh_db.record_js_secret(program_id, js_id, "firebase_api_key", "h3",
                              "AIza****")
    engine = CloudStorageEngine.for_program(fresh_db, program_id, {})
    report = engine.leaked_credential_report()
    kinds = {r["kind"]: r for r in report}
    assert set(kinds) == {"aws_secret_access_key", "firebase_api_key"}
    assert kinds["aws_secret_access_key"]["priority"] == 90
    assert kinds["aws_secret_access_key"]["source_url"] \
        == "https://example.com/app.js"

    out = asyncio.run(engine.run(limit=5, record=True))
    assert out["credential_recommendations"] == 2
    recs = fresh_db.list_recommendations(program_id, status="open")
    assert any(r["subject_ref"] == "aws:aws_secret_access_key" for r in recs)


# ---------------------------------------------------------------------------
# 2c. Monitoring bridge
# ---------------------------------------------------------------------------

def test_monitoring_bridge_delta_regression_and_refresh(fresh_db, program_id):
    from scanner.platform.monitoring.bridge import MonitoringBridge
    from scanner.platform.vuln.application_understanding import (
        ApplicationUnderstandingEngine,
    )

    url = "https://example.com/admin/panel"
    fresh_db.add_endpoint(program_id, "GET", url, params=["id"],
                          source="test")
    ApplicationUnderstandingEngine.for_program(
        fresh_db, program_id).build_profiles()

    def scan(findings):
        sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                                   program_id=program_id)
        for f in findings:
            fresh_db.record_finding(sid, f, program_id=program_id)
        return sid

    scan([{"class": "sqli", "target": url, "severity": "high",
           "evidence": "e1"}])
    scan([{"class": "xss", "target": url, "severity": "medium",
           "evidence": "x1"}])
    scan([{"class": "sqli", "target": url, "severity": "high",
           "evidence": "e1"},
          {"class": "xss", "target": url, "severity": "high",
           "evidence": "x1"}])

    bridge = MonitoringBridge.for_program(fresh_db, program_id)
    delta = bridge.delta_latest()
    assert delta["available"] is True
    assert [f["type"] for f in delta["new"]] == ["sqli"]
    assert [c["current"]["type"] for c in delta["changed"]] == ["xss"]
    assert delta["resolved"] == []
    assert [f["type"] for f in bridge.regressions(delta)] == ["sqli"]

    out = bridge.apply(record=True)
    assert out["regressions"] == 1
    assert out["recommendations"] == 1
    assert out["refreshed"]["endpoints"] == 1
    assert out["refreshed"]["hypotheses"] > 0
    recs = fresh_db.list_recommendations(program_id, status="open")
    assert any(r["subject_kind"] == "finding_regression" for r in recs)
    assert fresh_db.list_hypotheses(program_id, url=url)
    learning = fresh_db.list_learning(program_id)
    assert any(r["outcome"] == "regressed" for r in learning)


def test_monitoring_bridge_no_findings(fresh_db, program_id):
    from scanner.platform.monitoring.bridge import MonitoringBridge

    bridge = MonitoringBridge.for_program(fresh_db, program_id)
    assert bridge.delta_latest()["available"] is False
    assert bridge.apply()["available"] is False


# ---------------------------------------------------------------------------
# 3a. Planner execution under authorization gates
# ---------------------------------------------------------------------------

def test_planner_execution_blocks_authorized_steps(fresh_db, program_id):
    import os

    from scanner.platform.vuln import PlannerExecutor
    from scanner.platform.vuln.application_understanding import (
        ApplicationUnderstandingEngine,
    )

    os.environ.setdefault("SCANNER_ENCRYPTION_KEY", "test-key")
    url = "https://example.com/api/items/1"
    fresh_db.add_endpoint(program_id, "GET", url, params=["id"], source="t")
    fresh_db.add_endpoint(program_id, "GET",
                          "https://example.com/admin/panel",
                          params=["id"], source="t")
    ApplicationUnderstandingEngine.for_program(
        fresh_db, program_id).build_profiles()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    executor = PlannerExecutor.for_program(
        fresh_db, program_id, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    plan = executor.plan_for_url(url)
    assert plan and plan["steps"]
    engines = {(s["engine"], s["kind"]) for s in plan["steps"]}
    assert ("access_control", "idor") in engines
    assert ("mutation", "strip_auth") in engines

    out = asyncio.run(executor.execute_plan(plan, authorized=False))
    by_key = {(s["engine"], s["kind"]): s for s in out["steps"]}
    # Planner gate: authorized-required steps never reach the engine.
    assert by_key[("access_control", "idor")]["status"] == "blocked"
    assert by_key[("access_control", "bola")]["status"] == "blocked"
    # Safe step runs through the real mutation engine (differential sent).
    assert by_key[("mutation", "strip_auth")]["status"] == "executed"
    assert out["blocked"] >= 2 and out["executed"] >= 1
    assert out["errors"] == 0

    admin_plan = executor.plan_for_url("https://example.com/admin/panel")
    admin_out = asyncio.run(executor.execute_plan(admin_plan,
                                                  authorized=False))
    admin_by_kind = {s["kind"]: s for s in admin_out["steps"]}
    assert admin_by_kind["vertical"]["status"] == "blocked"
    assert admin_by_kind["horizontal"]["status"] == "blocked"


def test_planner_execution_authorized_access_test_runs(fresh_db, program_id):
    import os

    from scanner.platform.vuln import PlannerExecutor
    from scanner.platform.vuln.access_control import AccessTestingEngine
    from scanner.platform.vuln.application_understanding import (
        ApplicationUnderstandingEngine,
    )

    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    url = "https://example.com/admin/panel"
    fresh_db.add_endpoint(program_id, "GET", url, params=["id"], source="t")
    fresh_db.add_api_endpoint(program_id, "GET", url, source="test")
    ApplicationUnderstandingEngine.for_program(
        fresh_db, program_id).build_profiles()

    def handler(request: httpx.Request) -> httpx.Response:
        cookie = request.headers.get("cookie", "")
        if "sid=high" in cookie:
            return httpx.Response(200, json={"role": "admin"})
        return httpx.Response(403, json={"error": "forbidden"})

    access = AccessTestingEngine.for_program(
        fresh_db, program_id, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    access.add_profile("low", "user", "low", cookies={"sid": "low"})
    access.add_profile("high", "admin", "high", cookies={"sid": "high"})

    executor = PlannerExecutor.for_program(
        fresh_db, program_id, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    plan = executor.plan_for_url(url)
    out = asyncio.run(executor.execute_plan(plan, authorized=True))
    by_kind = {s["kind"]: s for s in out["steps"]
               if s["engine"] == "access_control"}
    assert by_kind["vertical"]["status"] == "executed"
    assert "candidate" in by_kind["vertical"]["detail"]["status"] \
        or by_kind["vertical"]["detail"]["status"] == "clear"
    assert out["errors"] == 0


# ---------------------------------------------------------------------------
# 3b. Re-validation + calibration
# ---------------------------------------------------------------------------

def _seed_finding(db, program_id, **kw):
    sid = db.record_scan(0, {}, "2026-01-01T00:00:00",
                         program_id=program_id)
    payload = {"class": "sqli", "target": "https://example.com/item",
               "severity": "high", "status": "vulnerable"}
    payload.update(kw)
    return db.record_finding(sid, payload, program_id=program_id)


def test_revalidate_detects_verdict_drift(fresh_db, program_id):
    from scanner.platform.vuln import CalibrationEngine

    long_evidence = "SQL injection confirmed via boolean differential " \
        "oracle: baseline 200/1000b vs payload 200/42b, repeated 3 times."
    f1 = _seed_finding(fresh_db, program_id, evidence=long_evidence)
    f2 = _seed_finding(fresh_db, program_id, title="weak", evidence="")

    engine = CalibrationEngine.for_program(fresh_db, program_id)
    first = engine.revalidate_program(record=True)
    assert first["checked"] == 2
    assert first["changed"] == []
    learning = fresh_db.list_learning(program_id)
    f1_outcomes = [r for r in learning if r["subject"] == f"finding:{f1}"]
    assert f1_outcomes and f1_outcomes[0]["outcome"] in (
        "validated", "candidate")
    f2_outcomes = [r for r in learning if r["subject"] == f"finding:{f2}"]
    assert f2_outcomes[0]["outcome"] == "insufficient-evidence"

    fresh_db.update_finding(f1, {"fp_confirmed": True})
    second = engine.revalidate_program(record=True)
    drifted = {c["finding_id"]: c for c in second["changed"]}
    assert f1 in drifted
    assert drifted[f1]["current"] == "false-positive-risk"
    recs = fresh_db.list_recommendations(program_id, status="open")
    assert any(r["subject_kind"] == "finding_revalidation"
               and r["subject_ref"] == f"finding:{f1}" for r in recs)


def test_calibration_view_aggregates(fresh_db, program_id):
    from scanner.platform.vuln import CalibrationEngine

    _seed_finding(fresh_db, program_id, evidence="x" * 80)
    fp = _seed_finding(fresh_db, program_id, title="fp",
                       evidence="y" * 80)
    fresh_db.update_finding(fp, {"fp_confirmed": True})
    fresh_db.record_learning(program_id, "sqli", "validated", delta=3)

    view = CalibrationEngine.for_program(
        fresh_db, program_id).calibration_view()
    assert view["findings_total"] == 2
    assert view["fp_confirmed"] == 1
    assert view["fp_rate"] == 0.5
    assert view["verdicts"].get("false-positive-risk") == 1
    rows = {r["class"]: r for r in view["by_class"]}
    assert rows["sqli"]["total"] == 2
    assert rows["sqli"]["fp_confirmed"] == 1
    assert view["adjustments"].get("sqli") == 3


# ---------------------------------------------------------------------------
# 4. AI triage (heuristic fallback + gated LLM)
# ---------------------------------------------------------------------------

def _llm_transport(content):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "choices": [{"message": {"content": content}}]})

    return httpx.MockTransport(handler)


def test_ai_triage_heuristic_fallback(fresh_db, program_id):
    from scanner.platform.ai import AI
    from scanner.platform.ai.triage import AITriage

    fid = _seed_finding(fresh_db, program_id, title="SQLi in item",
                        evidence="e" * 80)
    triage = AITriage.for_program(fresh_db, program_id, {})
    out = triage.explain_finding(fid)
    assert out["source"] == "heuristic"
    assert "SQLi in item" in out["text"]

    v = triage.validate_finding(fid)
    assert v["verdict"] in ("validated", "candidate")
    assert v["llm_rationale"] is None
    assert v["source"] == "heuristic"

    payloads = triage.suggest_payloads("amount")
    assert payloads == {"context": "amount", "source": "heuristic",
                        "values": ["0", "-1", "0.01"]}
    assert AI({}).enabled() is False


def test_ai_triage_llm_gated_and_verdict_deterministic(fresh_db, program_id):
    from scanner.platform.ai import AI
    from scanner.platform.ai.triage import AITriage

    weak = _seed_finding(fresh_db, program_id, title="weak", evidence="")
    cfg = {"ai_api_key": "k",
           "ai_endpoint": "https://llm.test/v1/chat/completions"}
    transport = _llm_transport("This is definitely validated and safe.")
    assert AI(cfg, transport=transport).enabled() is True

    triage = AITriage.for_program(fresh_db, program_id, cfg,
                                  transport=transport)
    v = triage.validate_finding(weak)
    # The model claims "validated"; the deterministic verdict wins.
    assert v["verdict"] == "insufficient-evidence"
    assert v["llm_rationale"] is not None
    assert v["source"] == "llm"

    out = triage.explain_finding(weak)
    assert out["source"] == "llm"
    assert out["text"] == "This is definitely validated and safe."


def test_ai_triage_opt_out_disables_llm(fresh_db, program_id):
    from scanner.platform.ai import AI
    from scanner.platform.ai.triage import AITriage

    cfg = {"ai_api_key": "k", "ai_enabled": False,
           "ai_endpoint": "https://llm.test/v1/chat/completions"}
    assert AI(cfg).enabled() is False
    fid = _seed_finding(fresh_db, program_id, title="optout",
                        evidence="e" * 80)
    triage = AITriage.for_program(fresh_db, program_id, cfg,
                                  transport=_llm_transport("should not run"))
    assert triage.explain_finding(fid)["source"] == "heuristic"


def test_ai_triage_payloads_allowlisted_rerank(fresh_db, program_id):
    from scanner.platform.ai.triage import AITriage

    cfg = {"ai_api_key": "k",
           "ai_endpoint": "https://llm.test/v1/chat/completions"}
    triage = AITriage.for_program(
        fresh_db, program_id, cfg,
        transport=_llm_transport("0.01\n999-hallucinated\n0\n"))
    out = triage.suggest_payloads("amount")
    assert out["source"] == "llm"
    assert out["values"] == ["0.01", "0", "-1"]


def test_ai_triage_query_router(fresh_db, program_id):
    from scanner.platform.ai.triage import AITriage

    fid = _seed_finding(fresh_db, program_id, title="crit bug",
                        severity="critical", evidence="e" * 80)
    triage = AITriage.for_program(fresh_db, program_id, {})

    out = triage.query("show me the calibration overview")
    assert out["intent"] == "calibration"
    assert out["data"]["findings_total"] >= 1

    out = triage.query("list critical findings")
    assert out["intent"] == "findings_by_severity"
    assert out["data"]["severity"] == "critical"
    assert out["data"]["count"] >= 1

    out = triage.query(f"validate finding {fid}")
    assert out["intent"] == "finding_validation"
    assert out["data"]["finding_id"] == fid

    out = triage.query("what is the weather on mars")
    assert out["intent"] == "unknown"
    assert out["source"] == "heuristic"


# -- 5b: distributed runner heartbeat/lease enforcement ---------------------

def test_distributed_runner_requires_postgres(fresh_db):
    from scanner.platform.infra.distributed_runner import DistributedRunner

    assert fresh_db.is_postgres() is False
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        DistributedRunner(fresh_db)


def test_distributed_runner_echo_executes_and_completes(fresh_db):
    from scanner.platform.infra.distributed_runner import DistributedRunner

    tid = fresh_db.enqueue_task("echo", {"a": 1})
    runner = DistributedRunner(fresh_db, worker_id="w-echo",
                               heartbeat_seconds=0.05,
                               require_postgres=False)
    runner.register_echo_handler()
    assert runner.run_once() is True
    assert runner.run_once() is False  # queue drained
    status = fresh_db.task_status(tid)
    assert status["status"] == "done"
    assert json.loads(status["result"])["handled"] == "echo"
    assert runner.processed == 1
    assert fresh_db.get_worker("w-echo") is not None


def test_distributed_runner_missing_handler_dead_letters(fresh_db):
    from scanner.platform.infra.distributed_runner import DistributedRunner

    tid = fresh_db.enqueue_task("nope", {}, max_attempts=2)
    runner = DistributedRunner(fresh_db, worker_id="w-nope",
                               require_postgres=False)
    assert runner.run_until_empty() == 2
    assert fresh_db.task_status(tid)["status"] == "dead"
    assert runner.failed == 2
    assert [t["id"] for t in fresh_db.list_dead_tasks()] == [tid]


def test_heartbeat_task_ownership_and_stale_reclaim(fresh_db):
    from datetime import UTC, datetime, timedelta

    from scanner.core.db import Task

    stale_id = fresh_db.enqueue_task("echo", {"n": 1}, max_attempts=3)
    fresh_id = fresh_db.enqueue_task("echo", {"n": 2}, max_attempts=3)
    claimed = fresh_db.claim_task("w1")
    assert claimed["id"] == stale_id
    claimed2 = fresh_db.claim_task("w1")
    assert claimed2["id"] == fresh_id
    # only the lease owner may heartbeat
    assert fresh_db.heartbeat_task(stale_id, "w2") is False
    assert fresh_db.heartbeat_task(stale_id, "w1") is True
    # backdate the first task's heartbeat beyond the lease window
    old = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    with fresh_db.session() as session:
        session.get(Task, stale_id).heartbeat_at = old
        session.commit()
    # dry run reports but does not reclaim
    assert fresh_db.reclaim_stale_tasks(lease_seconds=60, dry_run=True) == 1
    assert fresh_db.task_status(stale_id)["status"] == "running"
    # real reclaim requeues only the stale task (attempts remain)
    assert fresh_db.reclaim_stale_tasks(lease_seconds=60) == 1
    assert fresh_db.task_status(stale_id)["status"] == "queued"
    assert fresh_db.task_status(fresh_id)["status"] == "running"


def test_runner_lease_lost_discards_result(fresh_db):
    from scanner.core.db import Task
    from scanner.platform.infra.distributed_runner import DistributedRunner

    tid = fresh_db.enqueue_task("steal", {}, max_attempts=3)

    def stealing_handler(task):
        # simulate another worker taking over the lease mid-run
        with fresh_db.session() as session:
            session.get(Task, task["id"]).worker = "other"
            session.commit()
        return {"stolen": True}

    runner = DistributedRunner(fresh_db, worker_id="w-victim",
                               heartbeat_seconds=0.05,
                               require_postgres=False)
    runner.register_handler("steal", stealing_handler)
    assert runner.run_once() is True
    assert runner.lost == 1
    assert runner.processed == 0
    status = fresh_db.task_status(tid)
    assert status["status"] == "running"  # not completed by the victim
    assert json.loads(status["result"] or "{}") == {}


# -- 5c: evidence hash-chain recomputation + screenshot evidence ----------

def _evidence_store(fresh_db, program_id, tmp_path):
    from scanner.platform.vuln.evidence import EvidenceStore

    cfg = {"evidence": {"dir": str(tmp_path / "ev"), "encrypt": False}}
    return EvidenceStore.for_program(fresh_db, program_id, cfg)


def test_evidence_chain_recompute_detects_tamper(fresh_db, program_id,
                                                 tmp_path):
    from scanner.core.db import EvidenceChain

    store = _evidence_store(fresh_db, program_id, tmp_path)
    ids = [store.add("log", data=f"entry-{i}".encode())["id"]
           for i in range(3)]
    report = store.verify_chain()
    assert report["ok"] is True
    assert report["length"] == 3
    assert store.verify()["chain_ok"] is True
    # tamper with the middle chain entry's stored hash
    chain = fresh_db.list_evidence_chain()
    middle = chain[1]
    with fresh_db.session() as session:
        session.get(EvidenceChain, middle["id"]).hash = "0" * 64
        session.commit()
    report = store.verify_chain()
    assert report["ok"] is False
    broken = {b["entry_id"] for b in report["breaks"]}
    assert middle["id"] in broken
    assert store.verify()["chain_ok"] is False


def test_evidence_file_tamper_detected(fresh_db, program_id, tmp_path):
    store = _evidence_store(fresh_db, program_id, tmp_path)
    row = store.add("log", data=b"original bytes")
    target = tmp_path / "ev" / str(program_id) / f"{row['sha256']}.bin"
    target.write_bytes(b"tampered bytes!")
    result = store.verify(row["id"])
    assert result["evidence"][0]["state"] == "mismatch"
    assert result["evidence"][0]["expected"] == row["sha256"]


class _FakeShotDriver:
    def __init__(self, png=b"\x89PNG\r\n\x1a\nfake-png-bytes",
                 fail=False):
        self.png = png
        self.fail = fail
        self.visited = []
        self.closed = False

    def navigate(self, url):
        if self.fail:
            raise RuntimeError("navigation failed")
        self.visited.append(url)
        return {"url": url}

    def screenshot(self):
        return self.png

    def close(self):
        self.closed = True


def test_screenshot_evidence_capture(fresh_db, program_id, tmp_path):
    store = _evidence_store(fresh_db, program_id, tmp_path)
    sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                               program_id=program_id)
    fid = fresh_db.record_finding(
        sid, {"class": "xss", "target": "https://example.com/?q=1",
              "severity": "high", "status": "candidate"},
        program_id=program_id)
    driver = _FakeShotDriver()
    out = store.capture_screenshot("https://example.com/?q=1",
                                   finding_id=fid, driver=driver)
    assert out["available"] is True
    ev = out["evidence"]
    assert ev["kind"] == "screenshot"
    assert ev["mime"] == "image/png"
    assert driver.visited == ["https://example.com/?q=1"]
    assert driver.closed is False  # caller-owned driver stays open
    assert store.list(kind="screenshot", finding_id=fid)
    assert store.verify_chain()["ok"] is True
    # failing navigation reports unavailable instead of raising
    bad = store.capture_screenshot("https://example.com/",
                                   driver=_FakeShotDriver(fail=True))
    assert bad["available"] is False
    assert "navigation failed" in bad["reason"]


def test_evidence_export_chain_verifies(fresh_db, program_id, tmp_path):
    store = _evidence_store(fresh_db, program_id, tmp_path)
    store.add("response", data=b"HTTP/1.1 200 OK\r\n\r\nbody")
    store.add_screenshot_png(b"\x89PNG\r\n\x1a\nexport-shot",
                             url="https://example.com/")
    out = store.export(str(tmp_path / "bundle"))
    assert out["count"] == 2
    result = store.verify_export(out["out_dir"])
    assert result["ok"] is True
    assert result["count"] == 2
    # tampering with an exported file breaks verification
    victim = next((tmp_path / "bundle" / "files").glob("*.bin"))
    victim.write_bytes(b"forged")
    result = store.verify_export(out["out_dir"])
    assert result["ok"] is False
    assert any(b["reason"] == "digest mismatch"
               for b in result["breaks"])


# -- 5d: Prometheus DB exporter + crawl archival --------------------------

def test_prometheus_exporter_render(fresh_db, program_id):
    from scanner.platform.ops.prometheus_exporter import render_db_metrics

    fresh_db.enqueue_task("echo", {"a": 1})
    fresh_db.register_worker("w-metric", "testhost")
    sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                               program_id=program_id)
    fresh_db.record_finding(
        sid, {"class": "xss", "target": "https://example.com/",
              "severity": "high", "status": "candidate"},
        program_id=program_id)
    text = render_db_metrics(fresh_db)
    assert "# TYPE enumerator_tasks gauge" in text
    assert 'enumerator_tasks{status="queued"} 1' in text
    assert "enumerator_workers 1" in text
    assert 'enumerator_findings{severity="high",status="candidate"} 1' \
        in text
    assert "enumerator_scans 1" in text
    assert "enumerator_evidence_chain_ok 1" in text
    assert "enumerator_crawl_urls 0" in text


def test_archival_plan_strip_and_purge(fresh_db, program_id):
    from datetime import UTC, datetime, timedelta

    from scanner.core.db import CrawlForm, CrawlJob, CrawlParam, CrawlUrl
    from scanner.platform.ops.archival import CrawlArchival

    def days_ago(n):
        return (datetime.now(UTC) - timedelta(days=n)).isoformat()

    with fresh_db.session() as session:
        job = CrawlJob(program_id=program_id,
                       seed="https://example.com/", status="done")
        other_job = CrawlJob(program_id=program_id + 999,
                             seed="https://other.example/",
                             status="done")
        session.add_all([job, other_job])
        session.flush()
        old = CrawlUrl(job_id=job.id, url="https://example.com/old",
                       body="heavy body", dom_snapshot="<html/>",
                       request_headers='{"Cookie": "x"}',
                       body_size=10, created_at=days_ago(200))
        mid = CrawlUrl(job_id=job.id, url="https://example.com/mid",
                       body="mid body", body_size=8,
                       created_at=days_ago(60))
        young = CrawlUrl(job_id=job.id, url="https://example.com/new",
                         body="fresh body", body_size=10,
                         created_at=days_ago(1))
        foreign = CrawlUrl(job_id=other_job.id,
                           url="https://other.example/old",
                           body="foreign", body_size=7,
                           created_at=days_ago(200))
        session.add_all([old, mid, young, foreign])
        session.flush()
        session.add_all([
            CrawlParam(url_id=old.id, name="id"),
            CrawlParam(url_id=old.id, name="q"),
            CrawlForm(url_id=old.id, action="/login", method="POST"),
        ])
        session.commit()
        old_id, mid_id, young_id, foreign_id = (old.id, mid.id,
                                                young.id, foreign.id)

    engine = CrawlArchival.for_program(fresh_db, program_id)
    plan = engine.plan(strip_days=30, purge_days=180)
    assert plan["mode"] == "plan"
    assert plan["strip_rows"] == 2       # old + mid, scoped to program
    assert plan["purge_urls"] == 1
    assert plan["purge_params"] == 2
    assert plan["purge_forms"] == 1

    # dry run mutates nothing
    out = engine.run(strip_days=30, purge_days=180, execute=False)
    assert out["mode"] == "plan"
    with fresh_db.session() as session:
        assert session.get(CrawlUrl, old_id).body == "heavy body"

    # execute: old row purged with children, mid stripped, young kept,
    # other program untouched
    out = engine.run(strip_days=30, purge_days=180, execute=True,
                     vacuum=False)
    assert out["mode"] == "execute"
    assert out["vacuumed"] is False
    with fresh_db.session() as session:
        assert session.get(CrawlUrl, old_id) is None
        assert session.execute(
            CrawlParam.__table__.select()
            .where(CrawlParam.url_id == old_id)).fetchall() == []
        mid_row = session.get(CrawlUrl, mid_id)
        assert mid_row is not None
        assert mid_row.body == ""
        assert mid_row.request_headers == "{}"
        assert session.get(CrawlUrl, young_id).body == "fresh body"
        assert session.get(CrawlUrl, foreign_id).body == "foreign"


# -- 6: diff reports, SLA aging, tracker sync ------------------------------

def _seed_scan_finding(db, program_id, scan_id, cls, target, severity):
    return db.record_finding(
        scan_id, {"class": cls, "target": target,
                  "severity": severity, "status": "candidate"},
        program_id=program_id)


def test_diff_report_engine(fresh_db, program_id):
    from scanner.platform.vuln.diff_report import DiffReportEngine

    s1 = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                              program_id=program_id)
    _seed_scan_finding(fresh_db, program_id, s1, "sqli",
                  "https://example.com/a", "high")
    s2 = fresh_db.record_scan(0, {}, "2026-01-02T00:00:00",
                              program_id=program_id)
    _seed_scan_finding(fresh_db, program_id, s2, "xss",
                  "https://example.com/b", "medium")
    s3 = fresh_db.record_scan(0, {}, "2026-01-03T00:00:00",
                              program_id=program_id)
    _seed_scan_finding(fresh_db, program_id, s3, "sqli",
                  "https://example.com/a", "high")
    _seed_scan_finding(fresh_db, program_id, s3, "xss",
                  "https://example.com/b", "critical")

    report = DiffReportEngine.for_program(
        fresh_db, program_id).report()
    assert report["available"] is True
    assert str(report["scan_id"]) == str(s3)
    assert str(report["previous_scan_id"]) == str(s2)
    new_kinds = {(f.get("type") or f.get("class")) for f in report["new"]}
    assert new_kinds == {"sqli"}
    assert len(report["changed"]) == 1
    assert len(report["regressions"]) == 1
    reg = report["regressions"][0]
    assert (reg.get("type") or reg.get("class")) == "sqli"
    assert "## New findings (1)" in report["markdown"]
    assert "## Regressions (1)" in report["markdown"]
    assert report["scan_finding_counts"][str(s3)] == 2


def test_sla_aging_assigns_due_dates_and_reports(fresh_db, program_id):
    from datetime import UTC, datetime, timedelta

    from scanner.core.db import Finding
    from scanner.platform.vuln.sla_aging import SlaAgingEngine
    from scanner.risk.findings import FindingWorkflow

    def days_ago(n):
        return (datetime.now(UTC) - timedelta(days=n)).isoformat()

    sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                               program_id=program_id)
    crit = _seed_scan_finding(fresh_db, program_id, sid, "sqli",
                         "https://example.com/a", "critical")
    high = _seed_scan_finding(fresh_db, program_id, sid, "xss",
                         "https://example.com/b", "high")
    medium = _seed_scan_finding(fresh_db, program_id, sid, "ssrf",
                           "https://example.com/c", "medium")
    closed = _seed_scan_finding(fresh_db, program_id, sid, "idor",
                           "https://example.com/d", "critical")
    with fresh_db.session() as session:
        session.get(Finding, crit).created_at = days_ago(10)
        session.get(Finding, high).created_at = days_ago(5)
        session.get(Finding, medium).created_at = days_ago(100)
        session.get(Finding, closed).created_at = days_ago(30)
        session.commit()
    workflow = FindingWorkflow(fresh_db)
    workflow.set_due(medium, days_ago(1))
    workflow.transition(closed, "closed")

    out = SlaAgingEngine.for_program(fresh_db, program_id).apply(
        record=True, assign_due=True)
    assigned_ids = {a["id"] for a in out["assigned_due"]}
    assert assigned_ids == {crit, high}  # medium has due; closed excluded
    report = out["report"]
    # critical: created 10d ago + 7d policy -> breached
    assert report["by_severity"]["critical"]["breached"] == 1
    # medium: explicit past due date -> breached without assignment
    assert report["by_severity"]["medium"]["breached"] == 1
    assert report["totals"]["breached"] == 2
    assert report["totals"]["open"] == 3
    assert {b["id"] for b in report["escalate_candidates"]} == {crit}
    subjects = {(r["subject_kind"], r["subject_ref"])
                for r in fresh_db.list_recommendations(program_id)}
    assert ("sla_breach", f"finding:{crit}") in subjects
    assert workflow.get(crit)["sla_state"] == "breached"
    assert workflow.get(high)["sla_state"] == "ok"


def test_tracker_sync_push_pull_and_dedupe(fresh_db, program_id, tmp_path):
    from scanner.platform.ops.tracker_sync import TrackerSync, dedupe_key
    from scanner.risk.findings import FindingWorkflow

    sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                               program_id=program_id)
    fid = _seed_scan_finding(fresh_db, program_id, sid, "sqli",
                        "https://example.com/a", "high")

    calls = {"create": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/search/issues" in url:
            return httpx.Response(200, json={"total_count": 0,
                                             "items": []})
        if request.method == "POST" and url.endswith("/issues"):
            calls["create"] += 1
            body = json.loads(request.content)
            assert any(str(label).startswith("enum-")
                       for label in body["labels"])
            return httpx.Response(
                201, json={"number": 7,
                           "html_url": "https://github.com/o/r/issues/7",
                           "state": "open"})
        if request.method == "GET" and url.endswith("/issues/7"):
            return httpx.Response(200, json={"number": 7,
                                             "state": "closed"})
        return httpx.Response(404, json={})

    cfg = {"integrations": {
        "github_repo": "o/r", "github_token": "tok",
        "tracker_state": str(tmp_path / "tracker_state.json")}}
    syncer = TrackerSync(fresh_db, program_id, cfg,
                         transport=httpx.MockTransport(handler))
    first = syncer.push(fid)
    assert first["status"] == "created"
    assert first["external_id"] == 7
    assert first["dedupe_key"] == dedupe_key(
        program_id, {"class": "sqli",
                     "target": "https://example.com/a"})
    second = syncer.push(fid)
    assert second["status"] == "exists"
    assert calls["create"] == 1  # no duplicate issue created
    pulled = syncer.pull(fid)
    assert pulled["remote_state"] == "closed"
    assert pulled["applied"]["to"] == "fixed"
    workflow = FindingWorkflow(fresh_db)
    assert workflow.get(fid)["workflow_status"] == "fixed"


def test_tracker_sync_adopts_existing_remote(fresh_db, program_id,
                                             tmp_path):
    from scanner.platform.ops.tracker_sync import TrackerSync

    sid = fresh_db.record_scan(0, {}, "2026-01-01T00:00:00",
                               program_id=program_id)
    fid = _seed_scan_finding(fresh_db, program_id, sid, "xss",
                        "https://example.com/b", "medium")
    created = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "/search/issues" in url:
            return httpx.Response(200, json={
                "total_count": 1,
                "items": [{"number": 42,
                           "html_url": "https://github.com/o/r/issues/42",
                           "state": "open"}]})
        if request.method == "POST":
            created["count"] += 1
            return httpx.Response(201, json={"number": 99})
        return httpx.Response(404, json={})

    cfg = {"integrations": {
        "github_repo": "o/r", "github_token": "tok",
        "tracker_state": str(tmp_path / "tracker_state.json")}}
    syncer = TrackerSync(fresh_db, program_id, cfg,
                         transport=httpx.MockTransport(handler))
    result = syncer.push(fid)
    assert result["status"] == "exists_remote"
    assert result["external_id"] == 42
    assert created["count"] == 0
