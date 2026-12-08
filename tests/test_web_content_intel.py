import asyncio
import tempfile

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.recon.web_content_intel import WebContentIntelligenceEngine

ROOT_HTML = """<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4">
<script src="/wp-includes/js/wp-emoji-release.min.js"></script>
</head><body>
<form method="post" action="/login">
<input type="text" name="username">
<input type="password" name="password">
<input type="hidden" name="csrf_token" value="abc123">
<input type="file" name="upload_file">
</form>
<a href="/admin/backup.zip">backup</a>
<a href="/search?keyword=admin&page=3">search</a>
</body></html>"""

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://example.com/login?next=%2Fadmin</loc><priority>0.8</priority><lastmod>2026-01-01</lastmod></url>
<url><loc>https://example.com/api/users?page=2</loc><priority>0.5</priority><lastmod>2026-01-02</lastmod></url>
</urlset>"""

ROBOTS = """User-agent: *
Disallow: /admin
Disallow: /.git/config
Allow: /public
"""

SITEMAP_INDEX = """<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>https://example.com/sitemap-1.xml</loc></sitemap>
</sitemapindex>"""


def _db():
    db = Database(tempfile.mkdtemp() + "/web.db")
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
        if path == "/favicon.ico":
            return httpx.Response(200, content=b"icon-bytes",
                                  headers={"content-type": "image/x-icon"})
        if path == "/":
            return httpx.Response(200, text=ROOT_HTML,
                                  headers={"server": "nginx/1.24.0"})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def _engine(db, pid):
    return WebContentIntelligenceEngine.for_program(
        db, pid, {"web_intel_max_sitemap_urls": 50},
        transport=_transport())


def test_schema_version_is_14():
    assert SCHEMA_VERSION == "34"


def test_web_collect_persists_all_fact_types():
    db, pid = _db()
    engine = _engine(db, pid)
    out = asyncio.run(engine.collect("example.com"))
    assert out["robots"] == 3
    assert out["sitemap"] == 2
    assert out["favicons"] == 1
    assert out["technologies"] >= 2
    assert out["parameters"] >= 5

    robots = db.list_robots_entries(pid, "example.com")
    assert any(r["path"] == "/admin" and "sensitive" in r["description"]
               for r in robots)
    assert any(r["path"] == "/.git/config" and "hidden" in r["description"]
               for r in robots)

    sitemaps = db.list_sitemap_urls(pid, "example.com")
    assert len(sitemaps) == 2
    assert all(r["change_type"] == "new" for r in sitemaps)

    params = db.list_web_parameters(pid, "example.com")
    classes = {p["name"]: p["parameter_type"] for p in params}
    assert classes["password"] == "auth"
    assert classes["csrf_token"] == "auth"
    assert classes["upload_file"] == "file"
    assert classes["next"] == "redirect"
    assert classes["page"] == "search"
    assert classes["keyword"] == "search"

    favicons = db.list_favicon_fingerprints(pid, "example.com")
    assert favicons[0]["sha256"]
    assert favicons[0]["size"] == len(b"icon-bytes")

    tech = db.list_technology_stacks(pid, "example.com")
    categories = {t["name"]: t["category"] for t in tech}
    assert categories.get("WordPress") == "cms"
    assert categories.get("Nginx") == "server"
    db.close()


def test_sitemap_index_counts_child_sitemaps_and_urls():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text=ROBOTS)
        if path == "/sitemap.xml":
            return httpx.Response(200, text=SITEMAP_INDEX)
        if path == "/sitemap-1.xml":
            return httpx.Response(200, text=SITEMAP)
        if path == "/favicon.ico":
            return httpx.Response(404)
        return httpx.Response(200, text=ROOT_HTML)

    db, pid = _db()
    engine = WebContentIntelligenceEngine.for_program(
        db, pid, {"web_intel_max_sitemap_urls": 50},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.collect("example.com"))
    assert out["sitemap"] == 3
    assert len(db.list_sitemap_urls(pid, "example.com")) == 2
    db.close()


def test_web_out_of_scope_rejected():
    db, pid = _db()
    engine = _engine(db, pid)
    try:
        asyncio.run(engine.collect("evil.org"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_web_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    db.record_robots_entry(pid, "example.com", "/admin", "disallow",
                           "sensitive location")
    db.record_sitemap_url(pid, "example.com", "https://example.com/a")
    db.record_web_parameter(pid, "example.com", "https://example.com/",
                            "GET", "q", "query", "search")
    db.record_favicon_fingerprint(pid, "example.com", "https://example.com/favicon.ico",
                                  "digest", 10)
    db.record_technology_stack(pid, "example.com", "Nginx", "server")
    auth = Auth(db)
    auth.create_user("web", "web@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "web")).scalar_one()
    api = API(db, auth)
    for path, expected in (
        ("/api/web/robots", "robots"),
        ("/api/web/sitemap", "sitemap"),
        ("/api/web/parameters", "parameters"),
        ("/api/web/favicons", "favicons"),
        ("/api/web/technologies", "technologies"),
    ):
        code, payload = api.handle("GET", path, {"X-API-Key": key}, None)
        assert code == 200 and expected in payload
    db.close()


def test_web_cli_lists_technologies():
    from click.testing import CliRunner

    from scanner.main import cli

    db, pid = _db()
    db.record_technology_stack(pid, "example.com", "React",
                               "javascript_framework")
    db.close()
    runner = CliRunner()
    result = runner.invoke(cli, ["web-intel", "technologies",
                                 "--program", str(pid),
                                 "--db", db.path])
    assert result.exit_code == 0
    assert "React" in result.output