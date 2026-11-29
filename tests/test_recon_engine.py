import asyncio
import json
import tempfile

import httpx

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.core.scope import ScopeError
from scanner.platform.recon_intel import ReconEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/recon.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _transport():
    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "example.com":
            return httpx.Response(200, text="ok")
        if host == "crt.sh":
            return httpx.Response(200, json=[
                {"name_value": "a.example.com\n*.b.example.com"},
                {"name_value": "evil.org"}])
        if host == "jldc.me":
            return httpx.Response(200, text="c.example.com\nd.example.com")
        if host == "rapiddns.io":
            return httpx.Response(
                200, text="<td>e.example.com</td><td>evil.org</td>")
        if host == "dns.bufferover.run":
            return httpx.Response(200, json={"FDNS_A": [
                "1.2.3.4,f.example.com", "5.6.7.8,evil.org"]})
        if host == "web.archive.org":
            return httpx.Response(
                200, text="http://g.example.com/path\nhttp://evil.org/x")
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def _engine(db, pid, **cfg):
    base = {"http_timeout": 5.0, "recon_enrich": False,
            "recon_port_scan": False}
    base.update(cfg)
    return ReconEngine.for_program(db, pid, base, transport=_transport())


def test_schema_version():
    assert SCHEMA_VERSION == "17"


def test_passive_recon_provenance_and_scope():
    db, pid = _db()
    engine = _engine(db, pid)
    out = asyncio.run(engine.run("example.com", "passive"))
    assert out["mode"] == "passive"
    assert out["assets"] >= 6
    sources = db.list_recon_sources(pid)
    assert {s["kind"] for s in sources} >= {
        "crtsh", "anubis", "rapiddns", "bufferover", "wayback"}
    assert all(s["status"] == "completed" for s in sources)
    values = {r["asset_value"] for r in db.list_recon_results(pid)}
    assert "a.example.com" in values
    assert "evil.org" not in values
    assert db.list_targets(pid)
    db.close()


def test_recon_import_and_ip_asset():
    db, pid = _db()
    path = tempfile.mkdtemp() + "/assets.json"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"assets": ["a.example.com", "evil.org"]}, fh)
    engine = _engine(db, pid)
    out = asyncio.run(engine.import_results(path))
    assert out["assets"] == 1
    db.record_ip_asset(pid, "1.2.3.4", "AS1", "Org", [80], ["http"])
    ip = db.list_ip_assets(pid)[0]
    assert ip["asn"] == "AS1" and ip["ports"] == [80]
    db.close()


def test_recon_out_of_scope_rejected():
    db, pid = _db()
    engine = _engine(db, pid)
    try:
        asyncio.run(engine.run("evil.org", "passive"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()


def test_full_mode_port_scan_requires_authorization():
    db, pid = _db()
    engine = _engine(db, pid, recon_port_scan=True,
                     settings={"require_authorization": True},
                     authorization={"program": "p", "roots": ["example.com"],
                                    "actions": ["scan"]})
    out = asyncio.run(engine.run("example.com", "full"))
    assert out["mode"] == "full"
    ports = [s for s in db.list_recon_sources(pid) if s["kind"] == "ports"]
    assert ports and ports[0]["status"] == "error"
    assert db.list_ip_assets(pid) == []
    db.close()


def test_active_mode_with_mock_resolver_and_vhost(monkeypatch):
    db, pid = _db()

    class FakeResolver:
        concurrency = 5

        def __init__(self, cfg=None):
            pass

        async def resolves(self, host: str) -> bool:
            return host.startswith("a.")

    monkeypatch.setattr("scanner.platform.recon_intel.Resolver", FakeResolver)
    engine = _engine(db, pid)
    out = asyncio.run(engine.run("example.com", "active"))
    assert out["mode"] == "active"
    kinds = {s["kind"] for s in db.list_recon_sources(pid)}
    assert {"wordlist", "permutation", "vhost"} <= kinds
    db.close()


def test_disabled_source_never_executes():
    db, pid = _db()
    engine = _engine(db, pid, recon_disabled_sources=["crtsh"])
    asyncio.run(engine.run("example.com", "passive"))
    kinds = {s["kind"] for s in db.list_recon_sources(pid)}
    assert "crtsh" not in kinds
    assert "anubis" in kinds
    db.close()


def test_asn_mapping_from_dns():
    db, pid = _db()
    db.upsert_target(pid, "a.example.com", "subdomain")
    db.record_dns("a.example.com", "A", "a.example.com", "1.2.3.4")
    engine = _engine(db, pid)
    asyncio.run(engine._map_ips("example.com"))
    assets = db.list_ip_assets(pid)
    assert assets and assets[0]["ip"] == "1.2.3.4"
    db.close()


def test_nmap_xml_and_grepable_import():
    db, pid = _db()
    xml_path = tempfile.mkdtemp() + "/scan.xml"
    with open(xml_path, "w", encoding="utf-8") as fh:
        fh.write("""<nmap><host><address addr=\"1.2.3.4\" addrtype=\"ipv4\"/>
        <hostnames><hostname name=\"a.example.com\"/></hostnames>
        <ports><port portid=\"80\" protocol=\"tcp\"><state state=\"open\"/>
        <service name=\"http\"/></port></ports></host></nmap>""")
    grep_path = tempfile.mkdtemp() + "/scan.gnmap"
    with open(grep_path, "w", encoding="utf-8") as fh:
        fh.write("Host: 5.6.7.8 (b.example.com)\tPorts: 443/open/tcp//https//\n")
    engine = _engine(db, pid)
    first = asyncio.run(engine.import_nmap(xml_path))
    second = asyncio.run(engine.import_nmap(grep_path))
    assert first["assets"] == 1 and second["assets"] == 1
    assert {i["ip"] for i in db.list_ip_assets(pid)} == {"1.2.3.4", "5.6.7.8"}
    db.close()


def test_confidence_merge_and_diff():
    db, pid = _db()
    engine = _engine(db, pid)
    db.create_recon_source(pid, "low", "example.com")
    low = db.list_recon_sources(pid)[0]["id"]
    db.record_recon_result(low, "a.example.com", 0.4)
    db.create_recon_source(pid, "high", "example.com")
    high = db.list_recon_sources(pid)[1]["id"]
    db.record_recon_result(high, "a.example.com", 0.9)
    merged = engine.merged_assets()
    assert merged["a.example.com"]["confidence"] == 0.9
    diff = engine._diff({"a.example.com": {"confidence": 0.4}},
                        merged)
    assert diff["changed"] == ["a.example.com"]
    db.close()


def test_queue_submission():
    db, pid = _db()
    engine = _engine(db, pid)
    out = asyncio.run(engine.run("example.com", "passive", use_queue=True))
    assert out["queued"] is True and out["task_id"]
    assert db.task_status(out["task_id"])["status"] == "queued"
    assert db.list_recon_sources(pid) == []
    db.close()