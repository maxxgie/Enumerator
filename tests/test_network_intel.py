import asyncio
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.core.scope import ScopeError
from scanner.platform.recon.network_intel import NetworkEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/network.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.record_dns("www.example.com", "A", "www.example.com", "93.184.216.34")
    return db, pid


def _connector(ip: str, port: int, timeout: float) -> dict:
    if port == 22:
        return {"banner": "SSH-2.0-OpenSSH_8.9p1", "tls": {},
                "response_hash": "ssh", "service": "ssh", "error": ""}
    if port == 443:
        return {"banner": "HTTP/1.1 200 OK\r\nServer: nginx",
                "tls": {"subject": "CN=example.com", "issuer": "CN=Test CA",
                        "version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"},
                "response_hash": "https", "service": "https", "error": ""}
    return {"banner": "", "tls": {}, "response_hash": "",
            "service": "", "error": "closed"}


def test_schema_version_is_14():
    assert SCHEMA_VERSION == "34"


def test_network_collect_records_assets_ports_and_relations():
    db, pid = _db()
    cfg = {"network_ports": [22, 443], "network_max_hosts": 2,
           "network_max_ports": 10, "egress_guard": False,
           "rate_limit_global": 0.0, "rate_limit_per_host": 0.0}
    engine = NetworkEngine.for_program(db, pid, cfg, connector=_connector)
    out = asyncio.run(engine.collect("www.example.com"))
    assert out["open"] == 2
    ports = db.list_port_observations(pid, "www.example.com")
    assert {p["port"] for p in ports} == {22, 443}
    assert any(p["tls_enabled"] for p in ports)
    assets = {a["asset_value"] for a in db.list_network_assets(pid)}
    assert "www.example.com" in assets and "93.184.216.34" in assets
    assert any(r["relation"] == "exposes" for r in db.list_relations(pid))
    assert db.list_network_timeline(pid)
    assert db.list_intel(pid, kind="network")
    assert engine.history("www.example.com")
    scans = db.list_port_scans(pid, "www.example.com")
    assert {s["port"] for s in scans} == {22, 443}
    services = db.list_network_services(pid, "www.example.com")
    assert {s["service"] for s in services} == {"ssh", "https"}
    assert db.list_banner_evidence(pid, "www.example.com")
    assert db.list_service_versions(pid, "www.example.com")
    assert db.list_network_exposures(pid, "www.example.com")
    db.close()


def test_network_api_route():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth
    db, _pid = _db()
    auth = Auth(db)
    auth.create_user("net", "net@example.com", "Str0ng!Passw0rd", role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "net")).scalar_one()
    code, payload = API(db, auth).handle(
        "GET", "/api/network/services", {"X-API-Key": key}, None)
    assert code == 200 and "services" in payload
    db.close()


def test_network_out_of_scope_rejected():
    db, pid = _db()
    engine = NetworkEngine.for_program(db, pid, {"egress_guard": False},
                                      connector=_connector)
    try:
        asyncio.run(engine.collect("evil.org"))
        raise AssertionError("expected ScopeError")
    except ScopeError:
        pass
    db.close()