"""Regression tests for the blind Gruyere hunt defects.

Covers: hunt map/intel/report crashes, finding title/class/target
propagation, report hardening, intel normalizer guards, security-engine
persistence, and disposable-identity discovery.
"""

import asyncio
import os
import tempfile
from datetime import UTC, datetime

import httpx

from scanner.core.db import Database
from scanner.platform.auth.identity import IdentityPool
from scanner.platform.intel.intelligence_engine import IntelligenceEngine
from scanner.reporting.report import Report
from scanner.security.engine import ModuleOutput, SecurityEngine, SecurityModule
from scanner.workflow import workflows
from scanner.workflow.engine import WorkflowContext


def _db():
    os.environ.setdefault("SCANNER_ENCRYPTION_KEY", "test-key")
    db = Database(tempfile.mkdtemp() + "/regress.db")
    pid = db.create_program("p")
    return db, pid


class _Scope:
    def is_in_scope(self, host: str) -> bool:
        return host == "example.com" or host.endswith(".example.com")


def _ctx(db, pid, tmp_path=None, **kw):
    return WorkflowContext(
        db=db, program_id=pid, root="example.com",
        cfg_dict=kw.pop("cfg_dict", {"crawl_auto_identity": False}),
        scope=_Scope(), audit=None, metrics=None, fpdb=None,
        output_dir=str(tmp_path) if tmp_path else None, **kw)


def _scan_id(db):
    domain_id = db.upsert_domain("example.com")
    return db.record_scan(domain_id, {"total": 1}, datetime.now(UTC).isoformat())


# ---- record_finding shape handling ------------------------------------

def test_record_finding_security_shape_preserves_title_class_target():
    db, pid = _db()
    fid = db.record_finding(_scan_id(db), {
        "subdomain": "example.com", "status": "vulnerable",
        "title": "Missing CSP header", "class": "misconfig",
        "target": "https://example.com/", "severity": "medium",
        "confidence": 60, "evidence": "no CSP header returned",
        "cwe": "693",
    }, pid)
    row = db.get_finding(fid)
    assert row["title"] == "Missing CSP header"
    assert row["class"] == "misconfig"
    assert row["target"] == "https://example.com/"
    assert row["severity"] == "medium"
    db.close()


def test_record_finding_takeover_shape_still_works():
    db, pid = _db()
    fid = db.record_finding(_scan_id(db), {
        "subdomain": "a.github.io", "matched_service": "GitHub Pages",
        "final_target": "gone.github.io", "status": "vulnerable",
        "confidence": 90, "risk": {"severity": "high"},
        "evidence": "CNAME gone.github.io",
    }, pid)
    row = db.get_finding(fid)
    assert row["service"] == "GitHub Pages"
    assert row["target"] == "gone.github.io"
    db.close()


def test_record_finding_minimal_payload_does_not_keyerror():
    db, pid = _db()
    fid = db.record_finding(_scan_id(db), {"title": "x"}, pid)
    row = db.get_finding(fid)
    assert row["title"] == "x"
    assert row["status"] == "vulnerable"
    db.close()


# ---- Report hardening ---------------------------------------------------

def test_report_save_tolerates_hunt_shaped_results(tmp_path):
    out = Report(str(tmp_path)).save(["example.com"], [
        {"title": "Missing CSP header", "class": "misconfig",
         "target": "https://example.com/", "severity": "medium",
         "evidence": "no CSP"},
    ], 0.0)
    assert out["summary"]["confirmed"] == 1
    md = open(out["markdown"], encoding="utf-8").read()
    assert "Missing CSP header" in md or "misconfig" in md


def test_report_executive_and_compare_tolerate_missing_keys(tmp_path):
    report = Report(str(tmp_path))
    path = report.save_executive(
        ["example.com"],
        [{"status": "vulnerable", "risk": {"severity": "high"}}], 1.0)
    assert os.path.exists(path)
    delta = report.compare([{"status": "safe"}],
                           [{"target": "x.example.com", "status": "vulnerable"}])
    assert delta["current_total"] == 1


# ---- intel normalizer guards ---------------------------------------------

def test_normalizers_tolerate_bad_shapes():
    db, pid = _db()
    norm = IntelligenceEngine(db, pid).normalizer
    # Former crash: integer crawl stats where row lists were expected.
    assert norm.normalize_crawl_result(
        "example.com", {"pages": 21, "forms": 0, "js_files": 0}) == []
    assert norm.normalize_crawl_result("example.com", {}) == []
    assert norm.normalize_technology("example.com", {}) == 0
    assert norm.normalize_technology("example.com", None) == 0
    assert norm.normalize_http_response("example.com", {}) == 0
    assert norm.normalize_http_response("example.com", None) == 0
    assert norm.normalize_dns_discovery("example.com", 21) == []
    assert norm.normalize_dns_discovery("example.com", [None, "x"]) == []
    assert norm.normalize_js_analysis("example.com", {"secrets": 3}) == []
    assert norm.normalize_network_scan("example.com", {"ports": 5}) == []
    assert norm.normalize_network_scan("example.com", None) == []
    db.close()


# ---- workflows: crawl / intel / reporting --------------------------------

def test_workflows_crawl_ingests_real_rows(tmp_path, monkeypatch):
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    calls = {}

    class FakeCrawlEngine:
        transport = None

        def __init__(self, db=None, program_id=None, scope=None, cfg=None):
            self.db, self.pid = db, program_id

        async def crawl(self, seed, identity_name=None, extra_seeds=None):
            calls["identity_name"] = identity_name
            calls["extra_seeds"] = extra_seeds
            job = self.db.create_crawl_job(self.pid, seed, status="completed")
            url_id = self.db.record_crawl_url(
                job, seed + "app", status=200)
            self.db.record_crawl_form(
                url_id, seed + "app/submit", "POST",
                fields=[{"name": "q", "type": "text"}])
            return {"job_id": job, "pages": 1, "urls": 1, "params": 0,
                    "forms": 1, "js_files": 0}

    import scanner.platform.crawl as crawl_pkg
    monkeypatch.setattr(crawl_pkg, "CrawlEngine", FakeCrawlEngine)
    ctx = _ctx(db, pid, tmp_path,
               cfg_dict={"crawl_auto_identity": False,
                         "crawl_app_entries": ["/app"]})
    result = asyncio.run(workflows.crawl(ctx))
    assert result["pages"] == 1
    assert result["urls"] == 1
    assert calls["extra_seeds"] == ["https://example.com/app"]
    db.close()


def test_workflows_intelligence_ingests_stored_rows(tmp_path):
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    job = db.create_crawl_job(pid, "https://example.com/", status="completed")
    db.record_crawl_url(job, "https://example.com/app", status=200)
    result = asyncio.run(workflows.intelligence(_ctx(db, pid, tmp_path)))
    assert "scored" in result
    assert "summary" in result
    db.close()


def test_workflows_reporting_does_not_crash_on_security_findings(tmp_path):
    db, pid = _db()
    db.record_finding(_scan_id(db), {
        "subdomain": "example.com", "status": "vulnerable",
        "title": "No CSP header was returned.", "class": "misconfig",
        "target": "https://example.com/", "severity": "medium",
        "evidence": "No CSP header was returned.",
    }, pid)
    result = asyncio.run(workflows.reporting(_ctx(db, pid, tmp_path)))
    assert result["findings"] == 1
    md_files = list(tmp_path.glob("scan_*.md"))
    assert md_files
    assert "No CSP header" in md_files[0].read_text(encoding="utf-8")
    db.close()


# ---- security engine persistence -----------------------------------------

def test_security_engine_persists_title_class_target():
    db, pid = _db()
    engine = SecurityEngine(db, pid, "example.com")

    class FakeRunner:
        rules = []

        async def run(self, ctx, client):
            return ModuleOutput(
                status="completed", score=40,
                evidence=[{"url": "https://example.com/",
                           "description": "no CSP header", "source": "fake"}],
                findings=[{
                    "title": "No CSP header was returned.",
                    "description": "No CSP header was returned.",
                    "severity": "medium", "confidence": 60,
                    "endpoint": "https://example.com/", "cwe": "693",
                    "evidence_index": 0,
                }],
            )

    module = SecurityModule(name="fake-deep", description="fake",
                            version="1", dependencies=[], required_input=[],
                            risk_category="test", asset_types=["subdomain"],
                            runner=FakeRunner())
    result = asyncio.run(engine._run_one(
        module, "example.com", _scan_id(db), httpx.MockTransport(
            lambda request: httpx.Response(200, text="ok"))))
    assert result["status"] == "completed", result
    findings = db.list_findings(program_id=pid)
    assert len(findings) == 1
    assert findings[0]["title"] == "No CSP header was returned."
    assert findings[0]["class"] == "fake-deep"
    assert findings[0]["target"] == "https://example.com/"
    db.close()


def test_security_engine_tolerates_out_of_range_evidence_index():
    # A module whose finding carries an evidence_index beyond the evidence
    # list (e.g. csrf-deep passing its result-loop index) must not crash
    # the whole run with IndexError; the finding falls back to evidence 0.
    db, pid = _db()
    engine = SecurityEngine(db, pid, "example.com")

    class FakeRunner:
        rules = []

        async def run(self, ctx, client):
            return ModuleOutput(
                status="completed", score=40,
                evidence=[{"url": "https://example.com/reset",
                           "description": "analysis", "source": "fake"}],
                findings=[{
                    "title": "Potential CSRF",
                    "description": "no token",
                    "severity": "medium", "confidence": 50,
                    "endpoint": "/resetbutton/1", "cwe": "352",
                    "evidence_index": 7,
                }],
            )

    module = SecurityModule(name="fake-csrf", description="fake",
                            version="1", dependencies=[], required_input=[],
                            risk_category="test", asset_types=["subdomain"],
                            runner=FakeRunner())
    result = asyncio.run(engine._run_one(
        module, "example.com", _scan_id(db), httpx.MockTransport(
            lambda request: httpx.Response(200, text="ok"))))
    assert result["status"] == "completed", result
    findings = db.list_findings(program_id=pid)
    assert len(findings) == 1
    assert findings[0]["title"] == "Potential CSRF"
    db.close()


# ---- CLI finding rendering ------------------------------------------------

def test_print_finding_and_result_from_finding_include_title_class():
    from scanner.cli.operations import _print_finding, _result_from_finding

    row = {"id": 7, "title": "No CSP header was returned.",
           "class": "misconfig", "subdomain": "example.com",
           "service": None, "target": "https://example.com/",
           "status": "vulnerable", "workflow_status": "new",
           "severity": "medium", "confidence": 60, "http_status": 200,
           "cwe": "693", "evidence": "No CSP header was returned.",
           "assignee": None, "team": None, "due_at": None, "sla_state": None}
    _print_finding(row)  # must not raise on missing optional keys
    result = _result_from_finding(row)
    assert result["title"] == "No CSP header was returned."
    assert result["matched_service"] == "misconfig"
    assert result["final_target"] == "https://example.com/"


# ---- disposable identity discovery -----------------------------------------

def test_ensure_disposable_identity_logs_in_via_form():
    db, pid = _db()
    posts = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="post" action="/login">'
                '<input name="email" type="email">'
                '<input name="password" type="password">'
                '<input name="csrf_token" type="hidden" value="tok123">'
                '</form>'))
        if request.url.path == "/login" and request.method == "POST":
            posts.append(request.content.decode())
            assert "pw123456" in request.content.decode()
            assert "tok123" in request.content.decode()
            return httpx.Response(
                200, text="welcome",
                headers={"set-cookie": "sid=abc123; Path=/"})
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        username="u@example.com", password="pw123456"))
    assert ident is not None
    assert ident.cookies.get("sid") == "abc123"
    profiles = db.list_robust_auth_profiles(pid)
    assert [p["name"] for p in profiles] == ["disposable-test"]
    assert profiles[0]["metadata"]["disposable"] is True
    assert profiles[0]["metadata"]["username_field"] == "email"

    # Second call reuses the stored identity without re-posting credentials.
    posts_before = len(posts)
    again = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", transport=httpx.MockTransport(handler)))
    assert again is not None and again.cookies.get("sid") == "abc123"
    assert len(posts) == posts_before
    db.close()


def test_ensure_disposable_identity_returns_none_without_login_form():
    db, pid = _db()
    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(
            lambda request: httpx.Response(404, text="nope"))))
    assert ident is None
    db.close()


# ---- app-entry seed derivation (Rerun 2 follow-up) ------------------------

def test_derive_entry_candidates_prefers_uncrawled_linked_entry():
    from scanner.platform.crawl.engine import derive_entry_candidates

    pages = [
        {"url": "https://example.com/",
         "body": ('<A HREF="/start">Launch the app</A>'
                  '<a href="/part1">docs</a>'
                  '<a href="https://external.example/login">x</a>'
                  '<a href="/static/app.css">css</a>')},
        {"url": "https://example.com/part1", "body": "<p>no links</p>"},
    ]
    got = derive_entry_candidates(pages, host="example.com")
    assert got[0] == "https://example.com/start"
    assert all("external.example" not in u for u in got)
    assert all(not u.endswith(".css") for u in got)


def test_workflows_crawl_derives_entry_seeds_and_runs_second_pass(
        tmp_path, monkeypatch):
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    calls = []

    class FakeCrawlEngine:
        transport = None

        def __init__(self, db=None, program_id=None, scope=None, cfg=None):
            self.db, self.pid = db, program_id

        async def crawl(self, seed, identity_name=None, extra_seeds=None,
                        **kw):
            calls.append({"seed": seed, "identity_name": identity_name,
                          "extra_seeds": extra_seeds, "kw": kw})
            job = self.db.create_crawl_job(self.pid, seed, status="completed")
            if extra_seeds and any("/start" in s for s in extra_seeds):
                url_id = self.db.record_crawl_url(
                    job, "https://example.com/start", status=200, body="app")
                self.db.record_crawl_form(
                    url_id, "https://example.com/start/post", "POST",
                    fields=[{"name": "title", "type": "text"}])
                return {"job_id": job, "pages": 1, "urls": 1, "params": 0,
                        "forms": 1, "js_files": 0}
            self.db.record_crawl_url(
                job, seed, status=200,
                body='<A HREF="/start">Launch</A>')
            return {"job_id": job, "pages": 1, "urls": 1, "params": 0,
                    "forms": 0, "js_files": 0}

    import scanner.platform.crawl as crawl_pkg

    monkeypatch.setattr(crawl_pkg, "CrawlEngine", FakeCrawlEngine)

    async def _no_identity(self, *a, **kw):
        return None

    monkeypatch.setattr(IdentityPool, "ensure_disposable_identity",
                        _no_identity)
    ctx = _ctx(db, pid, tmp_path, cfg_dict={"crawl_auto_identity": True})
    result = asyncio.run(workflows.crawl(ctx))
    assert "https://example.com/start" in result["entry_seeds"]
    assert result["jobs"] == 2
    assert len(calls) == 2
    assert calls[1]["extra_seeds"] == ["https://example.com/start"]
    assert calls[1]["kw"].get("allow_robots_blocked_seeds") is True
    db.close()


def test_ensure_disposable_identity_follows_entry_candidate_link():
    db, pid = _db()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/start" and request.method == "GET":
            return httpx.Response(200, text='<a href="/register">Join</a>')
        if path == "/register" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="post" action="/do-register">'
                '<input name="username" type="text">'
                '<input name="password" type="password">'
                '<input name="csrf" type="hidden" value="tok9">'
                '</form>'))
        if path == "/do-register" and request.method == "POST":
            return httpx.Response(
                200, text="ok", headers={"set-cookie": "sid=xyz; Path=/"})
        if path == "/login" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="post" action="/do-login">'
                '<input name="username" type="text">'
                '<input name="password" type="password">'
                '</form>'))
        if path == "/do-login" and request.method == "POST":
            return httpx.Response(
                200, text="ok", headers={"set-cookie": "sid=xyz; Path=/"})
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        username="u@example.com", password="pw123456",
        entry_candidates=["https://example.com/start"]))
    assert ident is not None
    assert ident.cookies.get("sid") == "xyz"
    db.close()


# ---- failed security runs: cert retry + executive reporting ---------------

def test_security_engine_retries_once_on_certificate_error():
    db, pid = _db()
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError(
                "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify "
                "failed: Hostname mismatch, certificate is not valid "
                "for 'www.example.com'.")
        return httpx.Response(200, text="ok", headers={"x-test": "1"})

    class CertRunner:
        rules = []

        async def run(self, ctx, client):
            resp = await client.get(f"https://{ctx.asset}/")
            assert resp.status_code == 200
            return ModuleOutput(status="completed", score=0,
                                evidence=[{"url": f"https://{ctx.asset}/",
                                           "description": "fetched",
                                           "source": "fake"}],
                                findings=[])

    module = SecurityModule(name="cert-retry-fake", description="fake",
                            version="1", dependencies=[], required_input=[],
                            risk_category="test", asset_types=["subdomain"],
                            runner=CertRunner())
    engine = SecurityEngine(db, pid, "example.com")
    result = asyncio.run(engine._run_one(
        module, "www.example.com", _scan_id(db),
        httpx.MockTransport(handler)))
    assert result["status"] == "completed", result
    assert calls["n"] == 2
    db.close()


# ---- forced entry-seed subtree + two-hop identity probe -------------------

def test_crawl_engine_forced_entry_seed_propagates_robots_override(tmp_path):
    from scanner.core.scope import ProgramScope
    from scanner.platform.crawl.engine import CrawlEngine

    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text=(
                "User-agent: *\nDisallow: /start\nDisallow: /99\n"))
        if path == "/":
            return httpx.Response(200, text='<a href="/start">start</a>')
        if path == "/start":
            return httpx.Response(200, text='<a href="/99123">agree</a>')
        if path == "/99123":
            return httpx.Response(200, text=(
                '<form method="post" action="/99123/login">'
                '<input name="u" type="text">'
                '<input name="p" type="password">'
                '</form>'))
        return httpx.Response(404, text="nope")

    engine = CrawlEngine(
        db=db, program_id=pid,
        scope=ProgramScope.from_rules(db.list_scope_rules(pid)),
        cfg={"audit_log": str(tmp_path / "audit.jsonl")},
        transport=httpx.MockTransport(handler))
    res = asyncio.run(engine.crawl(
        "https://example.com/",
        extra_seeds=["https://example.com/start"],
        allow_robots_blocked_seeds=True))
    urls = {u["url"] for u in db.list_crawl_urls(pid, res["job_id"], limit=100)}
    assert "https://example.com/start" in urls
    assert "https://example.com/99123" in urls
    assert db.list_crawl_forms(pid, res["job_id"])
    db.close()


def test_crawl_engine_entry_seed_blocked_without_override(tmp_path):
    from scanner.core.scope import ProgramScope
    from scanner.platform.crawl.engine import CrawlEngine

    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /start\n")
        if path == "/":
            return httpx.Response(200, text='<a href="/start">start</a>')
        if path == "/start":
            return httpx.Response(200, text="app")
        return httpx.Response(404, text="nope")

    engine = CrawlEngine(
        db=db, program_id=pid,
        scope=ProgramScope.from_rules(db.list_scope_rules(pid)),
        cfg={"audit_log": str(tmp_path / "audit.jsonl")},
        transport=httpx.MockTransport(handler))
    res = asyncio.run(engine.crawl(
        "https://example.com/",
        extra_seeds=["https://example.com/start"]))
    urls = {u["url"] for u in db.list_crawl_urls(pid, res["job_id"], limit=100)}
    assert "https://example.com/start" not in urls
    db.close()


def test_ensure_disposable_identity_follows_two_hop_entry_chain():
    db, pid = _db()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/start" and request.method == "GET":
            return httpx.Response(200, text='<A HREF="/99123">Agree</A>')
        if path == "/99123" and request.method == "GET":
            return httpx.Response(200, text='<a href="/99123/login">Sign in</a>')
        if path == "/99123/login" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="post" action="/99123/login">'
                '<input name="username" type="text">'
                '<input name="password" type="password">'
                '</form>'))
        if path == "/99123/login" and request.method == "POST":
            return httpx.Response(
                200, text="ok", headers={"set-cookie": "sid=hop; Path=/"})
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        username="u@example.com", password="pw123456",
        entry_candidates=["https://example.com/start"]))
    assert ident is not None
    assert ident.cookies.get("sid") == "hop"
    db.close()


def test_ensure_disposable_identity_get_form_short_uid():
    # Legacy apps: GET forms, uid field with maxlength=16. The generated
    # email-shaped username must be constrained and submitted via GET.
    db, pid = _db()
    created: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        q = request.url.params
        if path == "/start" and request.method == "GET":
            return httpx.Response(200, text='<A HREF="/99123">Agree</A>')
        if path == "/99123" and request.method == "GET":
            return httpx.Response(200, text=(
                '<a href="/99123/newaccount.gtl">Create account</a>'))
        if path == "/99123/newaccount.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/saveprofile">'
                '<input type="hidden" name="action" value="new">'
                '<input type="text" name="uid" maxlength="16">'
                '<input type="password" name="pw">'
                '<input type="hidden" name="is_author" value="True">'
                '</form>'))
        if path == "/99123/saveprofile" and request.method == "GET":
            uid = q.get("uid", "")
            if "@" not in uid and len(uid) <= 16 and q.get("action") == "new":
                created["uid"] = uid
                created["pw"] = q.get("pw", "")
                return httpx.Response(
                    200, text="ok", headers={"set-cookie": "sid=ok; Path=/"})
            return httpx.Response(200, text="error")
        if path == "/99123/login" and request.method == "GET" and not q:
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/login">'
                '<input type="text" name="uid">'
                '<input type="password" name="pw">'
                '</form>'))
        if path == "/99123/login" and request.method == "GET":
            if q.get("uid") == created.get("uid") and q.get("pw") == created.get("pw"):
                return httpx.Response(
                    200, text="ok", headers={"set-cookie": "sid=ok; Path=/"})
            return httpx.Response(200, text="denied")
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        entry_candidates=["https://example.com/start"]))
    assert ident is not None
    assert ident.cookies.get("sid") == "ok"
    assert "@" not in created["uid"] and len(created["uid"]) <= 16
    profiles = db.list_robust_auth_profiles(pid)
    assert profiles and profiles[0]["username"] == created["uid"]
    db.close()


def test_ensure_disposable_identity_frontier_before_junk_candidates():
    # A long ranked candidate list must not starve the entry chain: links
    # discovered on the first candidate are probed before remaining seeds.
    db, pid = _db()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/start" and request.method == "GET":
            return httpx.Response(200, text='<A HREF="/99123/login">Sign in</A>')
        if path.startswith("/junk") and request.method == "GET":
            return httpx.Response(200, text="junk")
        if path == "/99123/login" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="post" action="/99123/login">'
                '<input name="username" type="text">'
                '<input name="password" type="password">'
                '</form>'))
        if path == "/99123/login" and request.method == "POST":
            return httpx.Response(
                200, text="ok", headers={"set-cookie": "sid=frontier; Path=/"})
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    candidates = ["https://example.com/start"] + [
        f"https://example.com/junk{i}" for i in range(15)]
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        username="u@example.com", password="pw123456",
        entry_candidates=candidates))
    assert ident is not None
    assert ident.cookies.get("sid") == "frontier"
    db.close()


def test_executive_reporting_check_completes_with_stored_findings():
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    db.record_finding(_scan_id(db), {
        "subdomain": "example.com", "status": "vulnerable",
        "title": "Missing CSP header", "class": "csp",
        "target": "https://example.com/", "severity": "medium",
        "confidence": 60, "evidence": "no CSP header returned",
        "cwe": "693",
    }, pid)
    db.record_finding(_scan_id(db), {
        "subdomain": "example.com", "status": "vulnerable",
        "title": "Info note", "class": "disclosure",
        "target": "https://example.com/", "severity": "informational",
        "evidence": "banner",
    }, pid)
    engine = SecurityEngine(db, pid, "example.com")
    results = asyncio.run(engine.run(
        ["executive-reporting"], assets=["example.com"],
        transport=httpx.MockTransport(
            lambda request: httpx.Response(404, text="nope")),
        force=True))
    assert results[0]["status"] == "completed", results
    db.close()


# ---- reflected-xss security module ----------------------------------------

def _run_reflected_xss(handler, param="uid"):
    import html as _html  # noqa: F401  (handlers close over their own imports)

    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    db.record_parameter_intel(
        pid, param, location="query",
        endpoint="https://example.com/snippets.gtl", method="GET")
    engine = SecurityEngine(db, pid, "example.com")
    results = asyncio.run(engine.run(
        ["reflected-xss"], assets=["example.com"],
        transport=httpx.MockTransport(handler), force=True))
    return db, pid, results


def test_reflected_xss_module_detects_unescaped_reflection():
    def handler(request: httpx.Request) -> httpx.Response:
        uid = request.url.params.get("uid")
        if uid is None:
            return httpx.Response(200, text="<html><body>home</body></html>")
        return httpx.Response(
            200, text=f"<html><body><h2>{uid}</h2></body></html>")

    db, pid, results = _run_reflected_xss(handler)
    assert results[0]["status"] == "completed", results
    assert results[0]["details"]["probed"] == 1
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "reflected-xss"]
    assert len(findings) == 1
    assert "Reflected XSS" in findings[0]["title"]
    assert findings[0]["severity"] == "medium"
    assert "uid=" in (findings[0].get("target") or "")
    db.close()


def test_reflected_xss_module_encoded_reflection_not_a_finding():
    import html as _html

    def handler(request: httpx.Request) -> httpx.Response:
        uid = request.url.params.get("uid")
        if uid is None:
            return httpx.Response(200, text="<html><body>home</body></html>")
        return httpx.Response(
            200, text=f"<html><body><h2>{_html.escape(uid)}</h2></body></html>")

    db, pid, results = _run_reflected_xss(handler)
    assert results[0]["status"] == "completed", results
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "reflected-xss"]
    assert findings == []
    db.close()


def test_reflected_xss_module_negative_control_suppresses_finding():
    # Handler wraps every value in <b>...</b>: the benign-marker negative
    # control then also yields verbatim attack syntax, so no finding.
    def handler(request: httpx.Request) -> httpx.Response:
        uid = request.url.params.get("uid")
        if uid is None:
            return httpx.Response(200, text="<html><body>home</body></html>")
        return httpx.Response(200, text=f"<html><body><b>{uid}</b></body></html>")

    db, pid, results = _run_reflected_xss(handler)
    assert results[0]["status"] == "completed", results
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "reflected-xss"]
    assert findings == []
    db.close()


def test_reflected_xss_module_skips_sensitive_params():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html><body>home</body></html>")

    db, pid, results = _run_reflected_xss(handler, param="csrf_token")
    assert results[0]["status"] == "completed", results
    assert results[0]["details"]["probed"] == 0
    db.close()


def test_cli_exposes_disposable_identity_and_active_confirm():
    from click.testing import CliRunner

    from scanner.main import cli

    runner = CliRunner()
    result = runner.invoke(cli, ["vuln", "--help"])
    assert result.exit_code == 0, result.output
    assert "audit" in result.output
    assert "active-confirm" in result.output
    result = runner.invoke(cli, ["auth-profile", "--help"])
    assert result.exit_code == 0, result.output
    assert "create-disposable" in result.output


# ---- Rerun 7 fix regressions: session honesty / CSRF GET / stored XSS ------

def _robust_profile(db, pid, name="disposable-test", **kw):
    kw.setdefault("auth_type", "form")
    kw.setdefault("login_url", "https://example.com/99123/login")
    kw.setdefault("username", "enumuser")
    kw.setdefault("password", "pw123456")
    kw.setdefault("metadata", {"username_field": "uid",
                                "password_field": "pw",
                                "login_method": "GET"})
    return db.add_robust_auth_profile(pid, name, **kw)


def test_session_manager_login_captures_cookie_set_on_redirect():
    # Auth cookie arrives on the 302 that login follows; the final
    # response carries no Set-Cookie, so the session must come from the
    # client jar (the Rerun 7 silent-unauthenticated defect).
    from scanner.platform.auth.session_manager import SessionManager

    db, pid = _db()
    profile_id = _robust_profile(db, pid)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/99123/login":
            q = request.url.params
            if q.get("uid") == "enumuser" and q.get("pw") == "pw123456":
                return httpx.Response(
                    302, headers={"location": "https://example.com/99123/home",
                                  "set-cookie": "sid=jarok; Path=/"})
            return httpx.Response(200, text="denied")
        if request.url.path == "/99123/home":
            return httpx.Response(200, text="authed")
        return httpx.Response(404, text="nope")

    manager = SessionManager(db, pid,
                             transport=httpx.MockTransport(handler))
    assert asyncio.run(manager.login(profile_id)) is True
    session = manager.get_session(profile_id)
    assert session is not None
    assert session.cookies.get("sid") == "jarok"
    state = db.get_session_state(profile_id)
    assert state and state["cookies"].get("sid") == "jarok"
    db.close()


def test_session_manager_login_without_cookie_change_is_not_a_session():
    # A 200 that re-renders the login page (no cookie set/changed) must
    # not be reported as a successful login.
    from scanner.platform.auth.session_manager import SessionManager

    db, pid = _db()
    profile_id = _robust_profile(db, pid)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="login failed")

    manager = SessionManager(db, pid,
                             transport=httpx.MockTransport(handler))
    assert asyncio.run(manager.login(profile_id)) is False
    state = db.get_session_state(profile_id)
    assert not state or not state["cookies"]
    db.close()


def test_load_profile_session_treats_empty_valid_session_as_absent():
    from scanner.platform.auth.session_manager import SessionManager

    db, pid = _db()
    profile_id = _robust_profile(db, pid)
    db.save_session_state(profile_id, cookies={}, headers={}, tokens={},
                          is_valid=True)
    manager = SessionManager(db, pid)
    assert manager.load_profile_session(profile_id) is None
    assert manager.get_session(profile_id) is None
    db.close()


def test_refresh_one_never_wipes_cookies_with_empty_session():
    from scanner.platform.auth.identity import Identity
    from scanner.platform.auth.session_manager import AuthSessionData

    db, pid = _db()
    pool = IdentityPool(db, pid)
    ident = Identity(name="x", source="robust", profile_id=1,
                     cookies={"sid": "keep"})

    class _FakeManager:
        def __init__(self, session):
            self._session = session

        def get_session(self, profile_id):
            return self._session

    empty = AuthSessionData(profile_id=1, cookies={}, headers={}, tokens={},
                            expires_at=None, is_valid=True, last_refresh=0.0)
    pool._refresh_one(ident, _FakeManager(empty))
    assert ident.cookies == {"sid": "keep"}

    fresh = AuthSessionData(profile_id=1, cookies={"sid": "new"},
                            headers={}, tokens={},
                            expires_at=None, is_valid=True, last_refresh=0.0)
    pool._refresh_one(ident, _FakeManager(fresh))
    assert ident.cookies == {"sid": "new"}
    db.close()


def test_ensure_session_requires_actual_auth_material():
    from scanner.platform.auth.identity import Identity

    db, pid = _db()
    empty_id = _robust_profile(db, pid, name="empty-test", login_url="",
                               cookies={})
    db.save_session_state(empty_id, cookies={}, headers={}, tokens={},
                          is_valid=True)
    pool = IdentityPool(db, pid)
    ident = Identity(name="empty-test", source="robust",
                     profile_id=empty_id, cookies={})
    assert asyncio.run(pool.ensure_session(ident)) is False

    ok_id = _robust_profile(db, pid, name="ok-test", login_url="",
                            cookies={"sid": "ok"})
    db.save_session_state(ok_id, cookies={"sid": "ok"}, headers={},
                          tokens={}, is_valid=True)
    ident2 = Identity(name="ok-test", source="robust", profile_id=ok_id,
                      cookies={})
    assert asyncio.run(pool.ensure_session(ident2)) is True
    assert ident2.cookies.get("sid") == "ok"

    # Stale loaded cookies must not mask a failed re-login: with an
    # empty stored session and no working login, ensure is False even
    # though the in-memory identity still carries (stale) cookies.
    stale_id = _robust_profile(db, pid, name="stale-test", login_url="",
                               cookies={"sid": "stale"})
    db.save_session_state(stale_id, cookies={}, headers={}, tokens={},
                          is_valid=True)
    ident3 = Identity(name="stale-test", source="robust",
                      profile_id=stale_id, cookies={"sid": "stale"})
    assert asyncio.run(pool.ensure_session(ident3)) is False
    assert ident3.cookies.get("sid") == "stale"
    db.close()


def test_auth_form_skips_credential_change_forms():
    from scanner.platform.auth.identity import _auth_form

    db, pid = _db()
    edit_html = (
        '<form method="get" action="/99123/saveprofile">'
        '<input type="hidden" name="action" value="update">'
        '<input type="password" name="oldpw">'
        '<input type="password" name="pw">'
        '<input type="text" name="icon">'
        '</form>')
    # The editprofile form alone must not be accepted as a login form.
    assert _auth_form(edit_html, "https://example.com/99123/editprofile.gtl") is None

    mixed = edit_html + (
        '<form method="get" action="/99123/login">'
        '<input type="text" name="uid">'
        '<input type="password" name="pw">'
        '</form>')
    form = _auth_form(mixed, "https://example.com/99123/editprofile.gtl")
    assert form is not None
    assert form["url"].endswith("/99123/login")
    assert [f["name"] for f in form["fields"]] == ["uid", "pw"]
    db.close()


def test_ensure_disposable_identity_sibling_login_after_register():
    # Registering establishes a session, so authenticated pages stop
    # linking to login and instead expose an editprofile form. The
    # persisted login metadata must describe the real sibling login
    # form (uid/pw @ /login), never the credential-change form.
    db, pid = _db()
    created: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        q = request.url.params
        if path == "/start" and request.method == "GET":
            return httpx.Response(200, text='<A HREF="/99123">Agree</A>')
        if path == "/99123" and request.method == "GET":
            return httpx.Response(200, text=(
                '<a href="/99123/editprofile.gtl">Profile</a>'
                '<a href="/99123/newaccount.gtl">Create account</a>'))
        if path == "/99123/editprofile.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/saveprofile">'
                '<input type="hidden" name="action" value="update">'
                '<input type="password" name="oldpw">'
                '<input type="password" name="pw">'
                '<input type="text" name="icon">'
                '<textarea name="private_snippet"></textarea>'
                '</form>'))
        if path == "/99123/newaccount.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/saveprofile">'
                '<input type="hidden" name="action" value="new">'
                '<input type="text" name="uid" maxlength="16">'
                '<input type="password" name="pw">'
                '<input type="hidden" name="is_author" value="True">'
                '</form>'))
        if path == "/99123/saveprofile" and request.method == "GET":
            if q.get("action") == "new" and "@" not in q.get("uid", "") \
                    and len(q.get("uid", "")) <= 16:
                created["uid"] = q.get("uid", "")
                created["pw"] = q.get("pw", "")
                return httpx.Response(
                    200, text="ok", headers={"set-cookie": "sid=regok; Path=/"})
            return httpx.Response(200, text="denied")
        if path == "/99123/login" and request.method == "GET" and not q:
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/login">'
                '<input type="text" name="uid">'
                '<input type="password" name="pw">'
                '</form>'))
        if path == "/99123/login" and request.method == "GET":
            if q.get("uid") == created.get("uid") \
                    and q.get("pw") == created.get("pw"):
                return httpx.Response(
                    200, text="ok", headers={"set-cookie": "sid=regok; Path=/"})
            return httpx.Response(200, text="denied")
        return httpx.Response(404, text="nope")

    pool = IdentityPool(db, pid)
    ident = asyncio.run(pool.ensure_disposable_identity(
        "https://example.com/", scope=_Scope(),
        transport=httpx.MockTransport(handler),
        entry_candidates=["https://example.com/start"]))
    assert ident is not None
    assert ident.cookies.get("sid") == "regok"
    profiles = db.list_robust_auth_profiles(pid)
    assert profiles
    meta = profiles[0]["metadata"]
    assert profiles[0]["login_url"].endswith("/99123/login"), profiles[0]
    assert meta["username_field"] == "uid"
    assert meta["password_field"] == "pw"
    assert meta["login_method"] == "GET"
    db.close()


def test_csrf_probe_exploit_honors_get_form_method():
    # Legacy apps declare state-changing forms as GET: the probe must
    # submit via GET (honoring form method/defaults), not blind POST.
    from scanner.platform.vuln.csrf import CsrfEngine

    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    store: list[str] = []
    action_methods: list[str] = []

    def render():
        items = "".join(f"<p>{v}</p>" for v in store)
        return ('<form method="get" action="/99123/newsnippet2.gtl">'
                '<input name="name" type="text">'
                '<textarea name="body"></textarea></form>' + items)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/99123/newsnippet.gtl" and request.method == "GET":
            return httpx.Response(200, text=render())
        if path == "/99123/newsnippet2.gtl":
            action_methods.append(request.method)
            if request.method != "GET":
                return httpx.Response(405, text="post ignored")
            store.append(request.url.params.get("name", ""))
            return httpx.Response(
                302, headers={"location": "https://example.com/99123/newsnippet.gtl"})
        return httpx.Response(404, text="nope")

    engine = CsrfEngine.for_program(
        db, pid, {"csrf": {"state_changing": True}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.probe_exploit(
        "https://example.com/99123/newsnippet.gtl",
        "https://example.com/99123/newsnippet2.gtl",
        authorized=True,
        readback_url="https://example.com/99123/newsnippet.gtl"))
    assert out["status"] == "candidate", out
    assert out["method"] == "GET"
    assert out["persisted"] is True
    assert action_methods == ["GET"]
    assert store and store[0].startswith("enumerator-csrf-")
    db.close()


def test_csrf_analyze_flags_tokenless_get_form_with_weak_cookie():
    from scanner.platform.vuln.csrf import CsrfEngine

    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.add_web_url(pid, "https://example.com/", headers={
        "set-cookie": "session=abc123; Path=/"})  # no SameSite -> missing
    job = db.create_crawl_job(pid, "https://example.com/")
    url_id = db.record_crawl_url(
        job, "https://example.com/99123/newsnippet2.gtl")
    db.record_crawl_form(
        url_id, "https://example.com/99123/newsnippet3.gtl", "GET",
        [{"name": "body", "type": "textarea", "value": ""}])
    engine = CsrfEngine.for_program(db, pid, {"csrf": {"state_changing": True}})
    out = engine.analyze(promote=True)
    assert out["cookie_posture"], out
    by_url = {r["target"]["url"]: r for r in out["results"]}
    result = by_url["https://example.com/99123/newsnippet3.gtl"]
    assert result["status"] == "candidate", result
    assert any("tokenless GET" in r for r in result["reasons"])
    db.close()


def _run_stored_xss(monkeypatch, *, render_escape=False, enabled=True):
    import html as _html

    if enabled:
        monkeypatch.setenv("ENUMERATOR_ENABLE_STORED_XSS", "1")
    else:
        monkeypatch.delenv("ENUMERATOR_ENABLE_STORED_XSS", raising=False)
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    profile_id = _robust_profile(db, pid, username="enumtest1",
                                 cookies={"sid": "ok"})
    db.save_session_state(profile_id, cookies={"sid": "ok"}, headers={},
                          tokens={}, is_valid=True)
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_url(job, "https://example.com/99123/newsnippet2.gtl")
    db.record_crawl_url(
        job, "https://example.com/99123/snippets.gtl?uid=enumtest1")
    store: list[str] = []

    def render_values():
        vals = store[-5:]
        if render_escape:
            vals = [_html.escape(v) for v in vals]
        return "".join(f"<div>{v}</div>" for v in vals)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/99123/newsnippet2.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/newsnippet3.gtl">'
                '<input name="name" type="text">'
                '<textarea name="body"></textarea></form>' + render_values()))
        if path == "/99123/newsnippet3.gtl" and request.method == "GET":
            for key in ("name", "body"):
                value = request.url.params.get(key, "")
                if value:
                    store.append(value)
            return httpx.Response(200, text=render_values())
        if path == "/99123/snippets.gtl" and request.method == "GET":
            return httpx.Response(200, text=render_values())
        return httpx.Response(404, text="nope")

    engine = SecurityEngine(db, pid, "example.com")
    results = asyncio.run(engine.run(
        ["stored-xss"], assets=["example.com"],
        transport=httpx.MockTransport(handler), force=True,
        identity_names=["disposable-test"]))
    return db, pid, results, store


def test_stored_xss_module_detects_verbatim_persisted_payload(monkeypatch):
    db, pid, results, store = _run_stored_xss(monkeypatch)
    assert results[0]["status"] == "completed", results
    assert results[0]["details"]["fields_persisted"] >= 1
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "stored-xss"]
    assert findings, db.list_findings(program_id=pid)
    assert "Stored XSS" in findings[0]["title"]
    assert findings[0]["severity"] == "high"
    db.close()


def test_stored_xss_module_escaped_render_is_not_a_finding(monkeypatch):
    db, pid, results, store = _run_stored_xss(monkeypatch, render_escape=True)
    assert results[0]["status"] == "completed", results
    # Benign canaries persist (escaped), so the module really probed;
    # escaped payloads must not become findings.
    assert results[0]["details"]["fields_persisted"] >= 1
    assert store
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "stored-xss"]
    assert findings == []
    db.close()


def test_stored_xss_module_skipped_when_disabled(monkeypatch):
    db, pid, results, store = _run_stored_xss(monkeypatch, enabled=False)
    assert results[0]["details"].get("reason") == "disabled", results
    assert store == []
    db.close()


def test_stored_xss_module_fills_password_for_credential_change_form(monkeypatch):
    # Profile-edit forms reject updates submitted without the current
    # password; the module must replay the identity's own password
    # (keeping the new-password field unchanged) to reach the fields.
    monkeypatch.setenv("ENUMERATOR_ENABLE_STORED_XSS", "1")
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    profile_id = _robust_profile(db, pid, username="enumtest1",
                                 cookies={"sid": "ok"})
    db.save_session_state(profile_id, cookies={"sid": "ok"}, headers={},
                          tokens={}, is_valid=True)
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_url(job, "https://example.com/99123/editprofile.gtl")
    store: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/99123/editprofile.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/saveprofile">'
                '<input type="hidden" name="action" value="update">'
                '<input type="password" name="oldpw">'
                '<input type="password" name="pw">'
                '<input type="text" name="icon">'
                '</form>'))
        if path == "/99123/saveprofile" and request.method == "GET":
            q = request.url.params
            if q.get("oldpw") != "pw123456":
                return httpx.Response(200, text="incorrect password")
            icon = q.get("icon", "")
            if icon:
                store.append(icon)
            return httpx.Response(200, text=f"<img src='{icon}'>")
        return httpx.Response(404, text="nope")

    engine = SecurityEngine(db, pid, "example.com")
    results = asyncio.run(engine.run(
        ["stored-xss"], assets=["example.com"],
        transport=httpx.MockTransport(handler), force=True,
        identity_names=["disposable-test"]))
    assert results[0]["status"] == "completed", results
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "stored-xss"]
    assert findings, results
    assert "icon" in findings[0]["title"]
    db.close()


def test_stored_xss_module_follows_links_to_form_page(monkeypatch):
    # Crawl only reached the snippets *list*; the compose form is one
    # link hop away ("New Snippet"). The module must follow it.
    monkeypatch.setenv("ENUMERATOR_ENABLE_STORED_XSS", "1")
    db, pid = _db()
    db.upsert_target(pid, "example.com", "subdomain")
    profile_id = _robust_profile(db, pid, username="enumtest1",
                                 cookies={"sid": "ok"})
    db.save_session_state(profile_id, cookies={"sid": "ok"}, headers={},
                          tokens={}, is_valid=True)
    job = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_url(
        job, "https://example.com/99123/snippets.gtl?uid=enumtest1")
    store: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/99123/snippets.gtl" and request.method == "GET":
            items = "".join(f"<div>{v}</div>" for v in store[-5:])
            return httpx.Response(200, text=(
                '<a href="/99123/newsnippet2.gtl">New Snippet</a>' + items))
        if path == "/99123/newsnippet2.gtl" and request.method == "GET":
            return httpx.Response(200, text=(
                '<form method="get" action="/99123/newsnippet3.gtl">'
                '<textarea name="snippet"></textarea></form>'))
        if path == "/99123/newsnippet3.gtl" and request.method == "GET":
            value = request.url.params.get("snippet", "")
            if value:
                store.append(value)
            items = "".join(f"<div>{v}</div>" for v in store[-5:])
            return httpx.Response(200, text=items)
        return httpx.Response(404, text="nope")

    engine = SecurityEngine(db, pid, "example.com")
    results = asyncio.run(engine.run(
        ["stored-xss"], assets=["example.com"],
        transport=httpx.MockTransport(handler), force=True,
        identity_names=["disposable-test"]))
    assert results[0]["status"] == "completed", results
    assert results[0]["details"]["forms"] >= 1
    findings = [f for f in db.list_findings(program_id=pid)
                if f.get("class") == "stored-xss"]
    assert findings, results
    db.close()


def test_cli_exposes_stored_xss_security_command():
    from click.testing import CliRunner

    from scanner.main import cli

    result = CliRunner().invoke(cli, ["scan", "security", "--help"])
    assert result.exit_code == 0, result.output
    assert "stored-xss" in result.output
