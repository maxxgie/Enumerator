import asyncio
import json
import tempfile
from pathlib import Path

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.recon.recon_intel import ReconEngine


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
    assert SCHEMA_VERSION == "34"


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

    monkeypatch.setattr("scanner.platform.recon.recon_intel.Resolver", FakeResolver)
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


def test_disabled_wordlist_never_executes(monkeypatch):
    db, pid = _db()

    class CountingResolver:
        calls = 0
        concurrency = 5

        def __init__(self, cfg=None):
            pass

        async def resolves(self, host: str) -> bool:
            CountingResolver.calls += 1
            return False

    monkeypatch.setattr("scanner.platform.recon.recon_intel.Resolver", CountingResolver)
    engine = _engine(db, pid, recon_disabled_sources=["wordlist"])
    asyncio.run(engine.run("example.com", "active"))
    assert CountingResolver.calls == 0
    kinds = {s["kind"] for s in db.list_recon_sources(pid)}
    assert "wordlist" not in kinds
    db.close()


def test_cloud_and_asn_sources_and_tech_asset_id():
    db, pid = _db()
    db.upsert_target(pid, "a.example.com", "subdomain")
    db.record_dns("a.example.com", "A", "a.example.com", "3.2.1.1")
    engine = _engine(db, pid)
    cloud = asyncio.run(engine._cloud("example.com"))
    assert cloud == {"a.example.com"}
    asyncio.run(engine._record_source(
        "cloud", "example.com", cloud, 0.75, {"kind": "cloud"}))
    assert db.list_recon_sources(pid)[0]["kind"] == "cloud"
    ips = asyncio.run(engine._asn("example.com"))
    assert ips == {"3.2.1.1"}
    asyncio.run(engine._record_ip_source(
        "asn", "example.com", ips, 0.8, {"kind": "asn"}))
    assert {s["kind"] for s in db.list_recon_sources(pid)} == {"cloud", "asn"}
    target = db.get_target(pid, "a.example.com")
    db.record_tech_hit(pid, "a.example.com", "AWS", source="recon",
                       asset_id=target["id"])
    hit = db.list_tech_hits(pid, "a.example.com")[0]
    assert hit["asset_id"] == target["id"]
    db.close()


def test_tls_sni_source(monkeypatch):
    db, pid = _db()
    engine = _engine(db, pid)

    class DummySocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class DummyContext:
        def wrap_socket(self, sock, server_hostname):
            return DummySocket()

    monkeypatch.setattr("scanner.platform.recon.recon_intel.socket.create_connection",
                        lambda *a, **k: DummySocket())
    monkeypatch.setattr("scanner.platform.recon.recon_intel.ssl.create_default_context",
                        lambda *a, **k: DummyContext())
    found = asyncio.run(engine._tls_sni("example.com", {"a.example.com"}))
    assert found == {"a.example.com"}
    db.close()


def test_recon_export_writes_manifest_raw_and_diff():
    db, pid = _db()
    engine = _engine(db, pid)
    asyncio.run(engine.run("example.com", "passive"))
    out_dir = tempfile.mkdtemp() + "/recon-evidence"
    out = engine.export("example.com", out_dir)
    assert (Path(out["manifest"]).exists())
    assert Path(out["raw_dir"]).is_dir()
    assert Path(out["diff"]).exists()
    db.close()