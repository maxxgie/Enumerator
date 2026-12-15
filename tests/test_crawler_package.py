import asyncio
import tempfile

import httpx

from scanner.core.db import Database
from scanner.platform.crawler import (
    CrawlerConfig,
    CrawlerEngine,
    CrawlerStorage,
    PriorityScheduler,
    WebURL,
    analyze_js,
    detect_technologies,
    parse_html,
    parse_sitemap,
)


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


def _single_url_transport(seen):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        if request.url.path == "/target":
            return httpx.Response(
                200, text="<a href='/other'>other</a><form action='/submit'>"
                          "<input name='q'></form>")
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        return httpx.Response(404, text="miss")

    return httpx.MockTransport(handler)


def _enqueue_crawl_url(db, pid):
    from scanner.platform.crawler.queue import CRAWL_QUEUE, CRAWL_URL_TASK

    return db.enqueue_task(
        CRAWL_URL_TASK,
        {"url": "https://example.com/target", "method": "GET",
         "classifications": ["payments"], "crawl_priority": 14,
         "program_id": pid},
        queue=CRAWL_QUEUE, priority=86)


def test_single_url_handler_crawls_one_page_and_echoes_payload():
    from scanner.platform.crawler.queue import make_single_url_handler

    db, pid = _db()
    seen: list = []
    handler = make_single_url_handler(
        db, transport=_single_url_transport(seen))
    out = handler({"program_id": pid, "url": "https://example.com/target",
                   "method": "POST", "classifications": ["payments"],
                   "crawl_priority": 14})
    assert out["url"] == "https://example.com/target"
    assert out["method"] == "POST"
    assert out["classifications"] == ["payments"]
    assert out["crawl_priority"] == 14
    assert out["pages"] == 1 and out["job_id"]
    # One-page refresh: the linked page is not fetched.
    assert set(p for _, p in seen) == {"/target"}
    db.close()


def test_crawler_task_worker_executes_crawl_url_from_crawler_queue():
    from scanner.platform.crawler.queue import CRAWL_QUEUE, CrawlerTaskWorker

    db, pid = _db()
    task_id = _enqueue_crawl_url(db, pid)
    seen: list = []
    worker = CrawlerTaskWorker(
        db, transport=_single_url_transport(seen))
    assert worker.run_once(queue=CRAWL_QUEUE) is True
    assert set(p for _, p in seen) == {"/target"}
    rows = db.list_tasks(limit=10, status="done")
    done = [r for r in rows if r.get("id") == task_id]
    assert done and done[0].get("name") == "crawl_url"
    assert db.list_tasks(limit=10, status="queued") == []
    db.close()


def test_distributed_runner_serves_crawl_url_via_payload_unwrap():
    from scanner.platform.crawler.queue import (
        CRAWL_QUEUE,
        CRAWL_URL_TASK,
        make_single_url_handler,
    )
    from scanner.platform.infra.distributed_runner import DistributedRunner

    db, pid = _db()
    task_id = _enqueue_crawl_url(db, pid)
    seen: list = []
    transport = _single_url_transport(seen)
    runner = DistributedRunner(db, queue=CRAWL_QUEUE,
                               require_postgres=False)
    # Same unwrap the `research distributed --crawl-handler` CLI registers.
    runner.register_handler(
        CRAWL_URL_TASK,
        lambda task: make_single_url_handler(db, transport=transport)(
            task["payload"]))
    assert runner.run_once() is True
    assert runner.failed == 0
    assert set(p for _, p in seen) == {"/target"}
    rows = db.list_tasks(limit=10, status="done")
    done = [r for r in rows if r.get("id") == task_id]
    assert done and done[0].get("name") == "crawl_url"
    db.close()


def test_crawler_api_and_cli():
    from click.testing import CliRunner
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.main import cli
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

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