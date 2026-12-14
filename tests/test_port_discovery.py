"""Port Discovery & Service Intelligence subsystem tests (Phases 2-20)."""

import asyncio
import json
import tempfile
import threading
from pathlib import Path

import pytest

from scanner.core.db import Database
from scanner.core.scope import ScopeError
from scanner.platform.network import (
    PORT_PROFILES,
    NetworkEventBus,
    PortScanner,
    parse_port_spec,
    resolve_port_profile,
)
from scanner.platform.network.scanner import NetworkScanner


def _db():
    db = Database(tempfile.mkdtemp() + "/portdiscovery.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.record_dns("www.example.com", "A", "www.example.com", "93.184.216.34")
    return db, pid


def _connector(ip: str, port: int, timeout: float) -> dict:
    if port == 22:
        return {"banner": "SSH-2.0-OpenSSH_8.9p1", "tls": {},
                "response_hash": "ssh", "error": ""}
    if port == 443:
        return {"banner": "HTTP/1.1 200 OK\r\nServer: nginx",
                "tls": {"subject": "CN=example.com", "issuer": "CN=Test CA",
                        "version": "TLSv1.3",
                        "cipher": "TLS_AES_256_GCM_SHA384"},
                "response_hash": "https", "error": ""}
    if port == 25:
        return {"banner": "", "tls": {}, "response_hash": "",
                "error": "timed out"}
    return {"banner": "", "tls": {}, "response_hash": "", "error": "closed"}


CFG = {"network_ports": [22, 443, 80, 25], "network_max_hosts": 2,
       "network_max_ports": 50, "egress_guard": False,
       "rate_limit_global": 0.0, "rate_limit_per_host": 0.0}


def _engine(db, pid, bus=None, **kw):
    engine = NetworkScanner.for_program(
        db, pid, dict(CFG), connector=_connector, **kw)
    if bus is not None:
        engine.events = bus
    return engine


# -- port spec / profiles -----------------------------------------------------

def test_parse_port_spec():
    assert parse_port_spec("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert parse_port_spec(" 443 , 22,22 ") == [22, 443]
    assert parse_port_spec("") == []
    assert parse_port_spec(None) == []
    assert parse_port_spec("0,70000,-5,abc,90-80") == []


def test_resolve_port_profile():
    assert resolve_port_profile("fast") == PORT_PROFILES["fast"]
    assert resolve_port_profile("extended") == PORT_PROFILES["extended"]
    assert len(resolve_port_profile("full")) == 65535
    assert resolve_port_profile("common", [22, 80]) == [22, 80]
    assert resolve_port_profile(None, [22]) == [22]
    assert resolve_port_profile("bogus", [22]) == [22]
    assert 3306 in resolve_port_profile("common")


def test_port_scanner_states():
    def connector(ip, port, timeout):
        if port == 1:  # silent-open: connected, no banner
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": "", "connected": True}
        if port == 2:  # refused
            return {"banner": "", "tls": {}, "response_hash": "",
                    "error": "", "state_hint": "closed"}
        return {"banner": "", "tls": {}, "response_hash": "",
                "error": "timed out"}

    scanner = PortScanner()
    scanner.grabber.connector = connector
    rows = {r["port"]: r["state"]
            for r in scanner.scan("example.com", "93.184.216.34",
                                  [1, 2, 3], 1.0)}
    assert rows == {1: "open", 2: "closed", 3: "filtered"}


def test_port_scanner_resume_and_cancel():
    calls = []

    def connector(ip, port, timeout):
        calls.append(port)
        return {"banner": "SSH-2.0-OpenSSH_9.0", "tls": {},
                "response_hash": "x", "error": ""}

    scanner = PortScanner()
    scanner.grabber.connector = connector
    rows = scanner.scan("example.com", "93.184.216.34", [22, 80], 1.0,
                        skip={22})
    assert [r["port"] for r in rows] == [80]
    assert calls == [80]

    cancel = threading.Event()
    cancel.set()
    rows = scanner.scan("example.com", "93.184.216.34", [22], 1.0,
                        cancel=cancel)
    assert rows == []


# -- collect: states, events, persistence -------------------------------------

def test_collect_states_events_and_history():
    db, pid = _db()
    bus = NetworkEventBus()
    seen: list[str] = []
    bus.subscribe("*", lambda e: seen.append(e.kind))
    engine = _engine(db, pid, bus=bus)
    out = asyncio.run(engine.collect("www.example.com"))
    assert out["open"] == 2
    assert out["states"] == {"open": 2, "closed": 1, "filtered": 1}

    scans = {s["port"]: s["state"]
             for s in db.list_port_scans(pid, "www.example.com")}
    assert scans == {22: "open", 443: "open", 80: "closed", 25: "filtered"}

    for kind in ("host_discovered", "port_discovered", "port_state_changed",
                 "service_identified", "technology_detected",
                 "certificate_discovered", "discovery_completed"):
        assert kind in seen, kind

    timeline = {t["event"] for t in db.list_network_timeline(pid)}
    assert "port_state_changed" in timeline
    assert "port_observed" in timeline

    services = {s["service"] for s in db.list_network_services(pid)}
    assert services == {"ssh", "https"}
    db.close()


def test_collect_profile_fast_probes_profile_only():
    db, pid = _db()
    probed: list[int] = []

    def connector(ip, port, timeout):
        probed.append(port)
        return {"banner": "", "tls": {}, "response_hash": "",
                "error": "closed"}

    engine = NetworkScanner.for_program(
        db, pid, dict(CFG), connector=connector)
    out = asyncio.run(engine.collect("www.example.com", profile="fast"))
    assert out["profile"] == "fast"
    assert set(probed) == set(PORT_PROFILES["fast"])
    db.close()


def test_collect_resume_skips_probed_ports():
    db, pid = _db()
    calls: list[int] = []

    def connector(ip, port, timeout):
        calls.append(port)
        return _connector(ip, port, timeout)

    engine = NetworkScanner.for_program(
        db, pid, dict(CFG), connector=connector)
    asyncio.run(engine.collect("www.example.com"))
    calls.clear()
    out = asyncio.run(engine.collect(
        "www.example.com", resume_ports={22, 443, 80, 25}))
    assert calls == []
    assert out["open"] == 0
    assert out["states"] == {"open": 0, "closed": 0, "filtered": 0}
    db.close()


def test_collect_cancelled():
    db, pid = _db()
    cancel = threading.Event()
    cancel.set()
    engine = _engine(db, pid)
    out = asyncio.run(engine.collect("www.example.com", cancel=cancel))
    assert out["cancelled"] is True
    assert out["open"] == 0
    db.close()


# -- authorization / scope safety ----------------------------------------------

def test_authorization_gate():
    db, pid = _db()
    engine = _engine(db, pid, authorized=False)
    with pytest.raises(ScopeError):
        asyncio.run(engine.collect("www.example.com"))

    cfg = dict(CFG, ports_authorized=False)
    engine = NetworkScanner.for_program(
        db, pid, cfg, connector=_connector)
    with pytest.raises(ScopeError):
        asyncio.run(engine.collect("www.example.com"))

    engine = _engine(db, pid, authorized=True)
    out = asyncio.run(engine.collect("www.example.com"))
    assert out["open"] == 2
    db.close()


def test_no_scope_rules_refuses():
    db = Database(tempfile.mkdtemp() + "/noscope.db")
    pid = db.create_program("p")
    engine = NetworkScanner.for_program(
        db, pid, dict(CFG), connector=_connector)
    with pytest.raises(ScopeError):
        asyncio.run(engine.collect("www.example.com"))
    db.close()


# -- findings bridge: observations, not instant vulnerabilities ----------------

def test_candidate_bridge_dedupes():
    db, pid = _db()
    engine = _engine(db, pid)
    asyncio.run(engine.collect("www.example.com"))
    cands = db.list_vuln_candidates(
        pid, vuln_class="network_exposure:ssh")
    assert len(cands) == 1
    assert cands[0]["status"] == "candidate"
    assert cands[0]["location"] == "www.example.com:22/tcp"

    asyncio.run(engine.collect("www.example.com"))
    cands = db.list_vuln_candidates(
        pid, vuln_class="network_exposure:ssh")
    assert len(cands) == 1
    db.close()


# -- reasoning / hypotheses -----------------------------------------------------

def test_hypotheses_network_exposure():
    from scanner.platform.vuln.hypotheses import generate_hypotheses

    profile = {"url": "https://example.com/",
               "services": [{"service": "mysql", "port": 3306,
                             "risk_level": "high"}]}
    cats = [h["category"] for h in generate_hypotheses(profile)]
    assert "network_service_exposure" in cats

    profile["services"][0]["risk_level"] = "low"
    cats = [h["category"] for h in generate_hypotheses(profile)]
    assert "network_service_exposure" not in cats


# -- reporting -------------------------------------------------------------------

def test_network_report_written(tmp_path):
    from scanner.reporting.report import Report

    db, pid = _db()
    asyncio.run(_engine(db, pid).collect("www.example.com"))
    paths = Report(str(tmp_path)).save_network_report(db, pid, str(tmp_path))
    assert paths
    for p in paths.values():
        assert Path(p).exists()
    json_path = next(p for p in paths.values() if str(p).endswith(".json"))
    data = json.loads(Path(json_path).read_text(encoding="utf-8"))
    rows = data if isinstance(data, list) else data.get("rows", [])
    assert any(r.get("service") == "ssh" for r in rows)
    db.close()


# -- CLI -------------------------------------------------------------------------

def test_cli_network_views(tmp_path):
    from click.testing import CliRunner

    from scanner.main import network

    dbpath = str(tmp_path / "cli.db")
    db = Database(dbpath)
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    asyncio.run(_engine(db, pid).collect("www.example.com"))
    db.close()

    runner = CliRunner()
    res = runner.invoke(network, ["ports", "--program", str(pid),
                                  "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "ssh" in res.output

    res = runner.invoke(network, ["assets", "--program", str(pid),
                                  "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "www.example.com" in res.output

    res = runner.invoke(network, ["history", "--program", str(pid),
                                  "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "port_observed" in res.output
