import asyncio
import tempfile
from datetime import UTC, datetime, timedelta

import httpx

from scanner.core.db import SCHEMA_VERSION, Database, DnsCache
from sqlalchemy import delete
from scanner.core.scope import ProgramScope
from scanner.platform.infra.infrastructure import classify_ip
from scanner.platform.infra.queue import AsyncWorker, DBQueue
from scanner.platform.intel.intelligence import IntelStore
from scanner.platform.intel.tech_intel import detect as detect_tech
from scanner.platform.recon.dns_intel import DNSEngine
from scanner.platform.recon.web_intel import APIDiscovery, WebCrawler


def _db():
    db = Database(tempfile.mkdtemp() + "/intel.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def test_schema_and_target_crud():
    assert SCHEMA_VERSION == "34"
    db, pid = _db()
    tid = db.upsert_target(pid, "api.example.com", "api", criticality=40,
                           metadata={"service": "AWS"})
    assert tid
    rows = db.list_targets(pid)
    assert rows[0]["value"] == "api.example.com"
    assert rows[0]["metadata"]["service"] == "AWS"
    db.upsert_target(pid, "api.example.com", "api", criticality=10)
    assert db.list_targets(pid)[0]["criticality"] == 40
    db.close()


def test_dns_engine_cache_history_and_diff():
    db, pid = _db()
    engine = DNSEngine(db, pid, resolvers=["1.1.1.1"])
    engine._query = lambda host, rtype, resolver: (
        ["1.2.3.4"] if rtype == "A" else
        ["v=spf1 include:example.com -all"] if rtype == "TXT" else [])
    out = asyncio.run(engine.collect("www.example.com"))
    assert out["count"] >= 2
    assert "A" in out["types"]
    assert db.cached_dns("www.example.com", "A") == ["1.2.3.4"]
    assert engine.history("www.example.com")
    engine._query = lambda host, rtype, resolver: (
        ["5.6.7.8"] if rtype == "A" else
        ["v=spf1 include:example.com -all"] if rtype == "TXT" else [])
    engine._cache.clear()
    # Clear DB cache so resolve() hits the mocked _query
    with db.session() as s:
        s.execute(delete(DnsCache).where(DnsCache.host == "www.example.com"))
        s.commit()
    asyncio.run(engine.collect("www.example.com"))
    diff = engine.diff("www.example.com")
    assert any(c["type"] == "A" and "5.6.7.8" in c["added"]
               and "1.2.3.4" in c["removed"] for c in diff["changes"])
    db.close()


def test_infrastructure_and_tech_version():
    info = classify_ip("104.16.0.1")
    assert info["cdn"] == "cloudflare"
    db, _pid = _db()
    db.add_tech_signature("Custom", "server", r"custom-x", r"custom/(\d+\.\d+)", 20)
    hits = detect_tech({"Server": "nginx/1.25.3", "X-Custom": "custom-x/2.1"}, "", db)
    names = {h["name"] for h in hits}
    assert "Nginx" in names and "Custom" in names
    assert any(h.get("version") == "1.25.3" for h in hits)
    db.close()


def test_cert_status_and_neighbors():
    db, pid = _db()
    store = IntelStore.for_program(db, pid)
    future = (datetime.now(UTC) + timedelta(days=10)).isoformat()
    store.record_cert("www.example.com", {
        "serial": "1", "sans": ["www.example.com", "api.example.com"],
        "not_after": future,
    })
    assert store.cert_status("www.example.com")["status"] == "expiring"
    assert "api.example.com" in store.discover_from_cert("www.example.com")
    store.ingest_scan("example.com", [{
        "subdomain": "api.example.com", "cname_chain": ["api.example.com", "lb.aws"],
        "final_target": "lb.aws", "matched_service": "AWS ELB",
    }])
    graph = store.neighbors("api.example.com")
    assert graph["nodes"] and graph["edges"]
    assert store.diff_assets()["targets"] >= 1
    db.close()


def test_web_crawl_js_and_api_discovery():
    db, pid = _db()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".js"):
            return httpx.Response(200, text=(
                'fetch("/api/users"); var k="AKIA1234567890ABCDEF";'
                ' react/17.0.2;'), headers={"content-type": "application/javascript"})
        return httpx.Response(200, text=(
            '<a href="/a">a</a><form action="/login"></form>'
            '<script src="/x.js"></script>'), headers={"content-type": "text/html"})

    crawler = WebCrawler(db, pid, ProgramScope.from_rules(db.list_scope_rules(pid)),
                         max_pages=5, transport=httpx.MockTransport(handler))
    res = asyncio.run(crawler.crawl("https://example.com/"))
    assert res.pages >= 1 and res.js_files >= 1
    assert db.list_web_urls(pid)
    js = db.list_js_files(pid)
    assert js and js[0]["secrets"]
    api = APIDiscovery(db, pid)
    out = api.discover()
    assert out["endpoints"] >= 1
    assert db.list_api_endpoints(pid)
    db.close()


def test_db_queue_and_async_worker():
    db, _ = _db()
    q = DBQueue(db, "default")
    q.add("a.example.com", 2)
    q.add("b.example.com", 1)
    assert q.remaining() == 2

    async def runner(host):
        return {"host": host, "ok": True}

    worker = AsyncWorker(db, runner, "w1", "default", poll_interval=0.01)
    assert asyncio.run(worker.run_once()) is True
    assert asyncio.run(worker.run_once()) is True
    assert asyncio.run(worker.run_once()) is False
    assert worker.processed == 2 and worker.failed == 0
    assert worker.health()["healthy"] is True
    db.close()