import asyncio
import sys
import tempfile
import types

import httpx

from scanner.core.db import Database, Endpoint, Parameter, SCHEMA_VERSION
from scanner.core.scope import ScopeError
from scanner.platform.crawler import (CrawlerEngine, CrawlerTaskWorker,
                                      PriorityScheduler, Spider,
                                      enqueue_crawl)
from scanner.core.scope import ProgramScope


def _db():
    db = Database(tempfile.mkdtemp() + "/hardening.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _transport():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.path == "/":
            return httpx.Response(200, text="<a href='/a'>a</a>")
        if request.url.path == "/a":
            return httpx.Response(200, text="a")
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_schema_v18_and_real_entities():
    assert SCHEMA_VERSION == "20"
    assert Endpoint.__tablename__ == "endpoints"
    assert Parameter.__tablename__ == "parameters"


def test_queue_worker_executes_crawl():
    db, pid = _db()
    out = enqueue_crawl(db, pid, "https://example.com/",
                        {"max_pages": 1}, "crawler")
    worker = CrawlerTaskWorker(db, transport=_transport())
    processed = worker.run_forever("crawler", max_idle=1)
    assert processed == 1
    assert db.get_crawl_job(out["job_id"])["status"] == "completed"
    assert db.crawler_stats(pid)["urls"] >= 1
    db.close()


def test_render_path_with_fake_playwright():
    db, pid = _db()
    job_id = db.create_crawl_job(pid, "https://example.com/")
    engine = CrawlerEngine.for_program(db, pid, transport=_transport())

    class FakePage:
        async def goto(self, url, wait_until=None):
            return None

        async def content(self):
            return "<html>rendered</html>"

    class FakeBrowser:
        async def new_page(self):
            return FakePage()

        async def close(self):
            return None

    class FakeChromium:
        async def launch(self):
            return FakeBrowser()

    class FakePlaywright:
        chromium = FakeChromium()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

    module = types.ModuleType("playwright.async_api")
    module.async_playwright = lambda: FakePlaywright()
    parent = types.ModuleType("playwright")
    parent.async_api = module
    old = (sys.modules.get("playwright"), sys.modules.get("playwright.async_api"))
    sys.modules["playwright"] = parent
    sys.modules["playwright.async_api"] = module
    try:
        asyncio.run(engine._render("https://example.com/", job_id))
    finally:
        if old[0] is None:
            sys.modules.pop("playwright", None)
        else:
            sys.modules["playwright"] = old[0]
        if old[1] is None:
            sys.modules.pop("playwright.async_api", None)
        else:
            sys.modules["playwright.async_api"] = old[1]
    rows = db.list_crawl_urls(pid, job_id)
    assert rows and rows[0]["dom_snapshot"] == "<html>rendered</html>"
    db.close()


def test_robots_and_sitemap_failures():
    db, pid = _db()
    engine = CrawlerEngine.for_program(db, pid, transport=_transport())
    try:
        asyncio.run(engine.import_sitemap("https://evil.org/sitemap.xml"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    path = tempfile.mkdtemp() + "/bad.xml"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("<urlset><url>")
    try:
        asyncio.run(engine.import_sitemap(path))
        raise AssertionError("expected parse error")
    except Exception:
        pass
    db.close()


def test_api_permission_and_stats():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("viewer", "viewer@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "viewer")).scalar_one()
    api = API(db, auth)
    code, payload = api.handle(
        "GET", "/api/crawler/stats?program_id=%d" % pid,
        {"X-API-Key": key}, None)
    assert code == 200 and "stats" in payload
    code, payload = api.handle(
        "POST", "/api/crawler/run", {"X-API-Key": key},
        {"program_id": pid, "seed": "https://example.com/"})
    assert code == 403
    db.close()


def test_backpressure_and_retention():
    scheduler = PriorityScheduler(max_pending=1)
    assert scheduler.enqueue("https://example.com/a")
    assert not scheduler.enqueue("https://example.com/b")
    scope = ProgramScope.from_rules([])
    spider = Spider(scope, max_pending=1)
    assert spider.enqueue("https://example.com/a")
    assert not spider.enqueue("https://example.com/b")

    db, pid = _db()
    db.create_crawl_job(pid, "https://example.com/")
    removed = db.purge_crawl_data(0)
    assert removed["jobs"] == 1
    assert db.crawler_stats(pid)["jobs"] == 0
    db.close()