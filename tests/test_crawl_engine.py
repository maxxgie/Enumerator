import asyncio
import tempfile

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.crawl import CrawlEngine, RobotsRules, canonicalize, priority_for

HOME = """<!doctype html><html><body>
<a href="/a?z=1&a=2#frag">a</a>
<a href="/admin/secret">admin</a>
<form method="post" action="/login">
<input type="text" name="username"><input type="password" name="password">
<input type="hidden" name="csrf" value="t">
</form>
<script src="/x.js"></script>
</body></html>"""

ROBOTS = "User-agent: *\nDisallow: /admin\nSitemap: https://example.com/sitemap.xml\n"
SITEMAP = """<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://example.com/login?next=%2Fadmin</loc></url></urlset>"""


def _db():
    db = Database(tempfile.mkdtemp() + "/crawl.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _transport():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text=ROBOTS)
        if path == "/sitemap.xml":
            return httpx.Response(200, text=SITEMAP)
        if path == "/x.js":
            return httpx.Response(200, text='fetch("/api/users")',
                                  headers={"content-type": "application/javascript"})
        if path == "/a":
            return httpx.Response(200, text="<a href='/b'>b</a>")
        if path == "/b":
            return httpx.Response(200, text="b")
        if path == "/login":
            return httpx.Response(200, text="login")
        if path == "/":
            return httpx.Response(200, text=HOME)
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_schema_version_is_18():
    assert SCHEMA_VERSION == "41"


def test_canonicalization_and_priority():
    assert canonicalize("HTTPS://Example.com:443/a/") == "https://example.com/a"
    assert canonicalize("https://example.com/a?b=2&a=1#x") == \
        "https://example.com/a?a=1&b=2"
    assert priority_for("https://example.com/admin", 0) < \
        priority_for("https://example.com/a.png", 0)


def test_priority_sensitive_paths_and_classifications():
    # Sensitive-function URLs are queued ahead of generic pages of the
    # same shape, but never ahead of their legacy band neighbours.
    assert priority_for("https://example.com/login", 0) < \
        priority_for("https://example.com/about", 0)
    assert priority_for("https://example.com/checkout", 0) < \
        priority_for("https://example.com/about", 0)
    base = priority_for("https://example.com/step", 0)
    classified = priority_for("https://example.com/step", 0,
                              classifications=["payments", "checkout"])
    assert classified < base
    # Static assets stay last even when classified / sensitive-shaped.
    assert priority_for("https://example.com/pay.png", 0,
                        classifications=["payments"]) >= 90
    # Depth penalty still applies on top of adjustments.
    assert priority_for("https://example.com/login", 2) == \
        priority_for("https://example.com/login", 0) + 10
    # Legacy bands unchanged for plain URLs.
    assert priority_for("https://example.com/admin", 0) == 10
    assert priority_for("https://example.com/x?y=1", 0) == 20
    assert priority_for("https://example.com/api/items", 0) == 25
    assert priority_for("https://example.com/about", 0) == 40


def test_robots_longest_match_and_allow():
    rules = RobotsRules.from_text(
        "User-agent: *\nDisallow: /admin\nAllow: /admin/public\n")
    assert not rules.allowed("https://example.com/admin/x")
    assert rules.allowed("https://example.com/admin/public/x")
    assert rules.allowed("https://example.com/ok")


def test_crawl_job_records_urls_params_forms_and_skips_disallowed():
    db, pid = _db()
    engine = CrawlEngine.for_program(db, pid, transport=_transport())
    out = asyncio.run(engine.crawl("https://example.com/", max_pages=10))
    job = db.get_crawl_job(out["job_id"])
    assert job["status"] == "completed"
    assert job["pages"] >= 3
    urls = db.list_crawl_urls(pid, out["job_id"])
    assert any(u["url"] == "https://example.com/a?a=2&z=1" for u in urls)
    assert not any("/admin" in u["url"] for u in urls)
    params = db.list_crawl_params(pid, out["job_id"])
    assert any(p["name"] == "next" and p["location"] == "query" for p in params)
    assert any(p["name"] == "password" and p["location"] == "body"
               for p in params)
    forms = db.list_crawl_forms(pid, out["job_id"])
    assert forms and forms[0]["method"] == "POST"
    assert db.list_js_files(pid)
    db.close()


def test_crawl_out_of_scope_rejected():
    db, pid = _db()
    engine = CrawlEngine.for_program(db, pid, transport=_transport())
    try:
        asyncio.run(engine.crawl("https://evil.org/"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_crawl_without_scope_rules_rejected():
    db = Database(tempfile.mkdtemp() + "/crawl-no-scope.db")
    pid = db.create_program("p")
    engine = CrawlEngine.for_program(db, pid, transport=_transport())
    try:
        asyncio.run(engine.crawl("https://example.com/"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_crawl_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    job_id = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_url(job_id, "https://example.com/a")
    db.record_crawl_param_for_url(job_id, "https://example.com/a", "q")
    auth = Auth(db)
    auth.create_user("crawl", "crawl@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "crawl")).scalar_one()
    api = API(db, auth)
    code, payload = api.handle("GET", "/api/crawl/jobs?program_id=%d" % pid,
                               {"X-API-Key": key}, None)
    assert code == 200 and payload["jobs"]
    code, payload = api.handle(
        "GET", "/api/crawl/urls?program_id=%d&job_id=%d" % (pid, job_id),
        {"X-API-Key": key}, None)
    assert code == 200 and payload["urls"]
    db.close()


def test_crawl_cli_jobs():
    from click.testing import CliRunner

    from scanner.main import cli

    db, pid = _db()
    db.create_crawl_job(pid, "https://example.com/")
    db.close()
    result = CliRunner().invoke(cli, ["crawl", "jobs", "--program", str(pid),
                                      "--db", db.path])
    assert result.exit_code == 0
    assert "example.com" in result.output


def test_crawl_auth_cookie_and_graph_export(monkeypatch):
    from cryptography.fernet import Fernet
    key = Fernet.generate_key()
    monkeypatch.setenv("SCANNER_ENCRYPTION_KEY", key.decode())
    db, pid = _db()
    token = Fernet(key).encrypt(b'{"session":"abc"}')
    db.put_crawl_session(pid, "auth", token.decode())

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.path == "/":
            assert "session=abc" in request.headers.get("cookie", "")
            return httpx.Response(200, text="<a href='/a'>a</a>")
        if request.url.path == "/a":
            return httpx.Response(200, text="a")
        return httpx.Response(404)

    engine = CrawlEngine.for_program(
        db, pid, transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.crawl(
        "https://example.com/", auth_profile="auth", max_pages=2))
    graph = engine.export_graph(out["job_id"])
    assert graph["seed"] == "https://example.com/"
    assert len(graph["nodes"]) >= 2
    db.close()


def test_crawl_session_encrypted(monkeypatch):
    from cryptography.fernet import Fernet
    key = Fernet.generate_key()
    monkeypatch.setenv("SCANNER_ENCRYPTION_KEY", key.decode())
    db, pid = _db()
    token = Fernet(key).encrypt(b'{"session":"cookie"}')
    db.put_crawl_session(pid, "default", token.decode())
    row = db.get_crawl_session(pid, "default")
    assert row and row["cookies_encrypted"] == token.decode()
    assert "cookie" not in row["cookies_encrypted"]
    db.close()