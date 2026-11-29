import asyncio
import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.crawler import (CrawlerConfig, CrawlerEngine,
                                      CrawlerStorage, PriorityScheduler,
                                      WebURL, analyze_js, detect_technologies,
                                      parse_html, parse_sitemap)


def _db():
    db = Database(tempfile.mkdtemp() + "/crawler.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _transport():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if path == "/pending":
            return httpx.Response(200, text="<a href='/done'>done</a>")
        if path == "/done":
            return httpx.Response(200, text="done")
        if path == "/":
            return httpx.Response(200, text="<a href='/pending'>pending</a>")
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_crawler_config_and_aliases():
    cfg = CrawlerConfig.from_mapping({"max_pages": 7, "unknown": 1})
    assert cfg.max_pages == 7
    assert cfg.to_engine_cfg()["crawl_max_pages"] == 7
    assert WebURL.__tablename__ == "web_urls"


def test_parse_html_and_js_analyzer():
    facts = parse_html(
        "<a href='/a'>a</a><script src='/x.js'></script>"
        "<form method='post' action='/login'><input name='u'></form>",
        "https://example.com")
    assert facts.links == ["https://example.com/a"]
    assert facts.scripts == ["https://example.com/x.js"]
    assert facts.forms[0]["method"] == "POST"
    js = analyze_js("https://example.com/x.js",
                    'fetch("/api/users"); var k="AKIA1234567890ABCDEF";')
    assert "/api/users" in js.endpoints
    assert js.secrets and js.libraries == []
    assert detect_technologies({"Server": "nginx"}, "jquery") [0]["name"] == "jquery"


def test_scheduler_and_sitemap():
    scheduler = PriorityScheduler()
    assert scheduler.enqueue("https://example.com/b", priority=20)
    assert scheduler.enqueue("https://example.com/a", priority=10)
    assert scheduler.pending() == 2
    first = asyncio.run(scheduler.dequeue())
    assert first.url == "https://example.com/a"
    assert parse_sitemap(
        "<urlset><url><loc>https://example.com/x</loc></url></urlset>"
    ) == ["https://example.com/x"]


def test_crawler_resume_and_storage():
    db, pid = _db()
    job_id = db.create_crawl_job(pid, "https://example.com/")
    db.record_crawl_url(job_id, "https://example.com/pending")
    storage = CrawlerStorage(db, pid)
    assert storage.list_urls(job_id)
    engine = CrawlerEngine.for_program(db, pid, transport=_transport())
    out = asyncio.run(engine.resume(job_id))
    assert out["pages"] >= 2
    assert db.get_crawl_job(job_id)["status"] == "completed"
    db.close()


def test_crawler_api_and_cli():
    from click.testing import CliRunner
    from scanner.core.db import User
    from scanner.main import cli
    from scanner.platform.api import API
    from scanner.platform.auth import Auth
    from sqlalchemy import select

    db, pid = _db()
    db.create_crawl_job(pid, "https://example.com/")
    auth = Auth(db)
    auth.create_user("crawler", "crawler@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "crawler")).scalar_one()
    api = API(db, auth)
    code, payload = api.handle(
        "GET", "/api/crawler/jobs?program_id=%d" % pid,
        {"X-API-Key": key}, None)
    assert code == 200 and payload["jobs"]
    result = CliRunner().invoke(cli, ["crawl", "jobs", "--program", str(pid),
                                      "--db", db.path])
    assert result.exit_code == 0
    db.close()