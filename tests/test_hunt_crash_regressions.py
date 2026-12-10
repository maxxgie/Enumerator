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
