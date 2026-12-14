"""Port Discovery & Service Intelligence subsystem tests (Phases 2-20)."""

import asyncio
import json
import struct
import tempfile
import threading
from pathlib import Path

import pytest

from scanner.core.db import Database
from scanner.core.scope import ScopeError
from scanner.platform.network import (
    PORT_PROFILES,
    NetworkEvent,
    NetworkEventBus,
    PortScanner,
    attach_timeline_sink,
    detach_timeline_sink,
    parse_port_spec,
    resolve_port_profile,
)
from scanner.platform.network.events import HOST_DISCOVERED
from scanner.platform.network.port_scanner import (
    _parse_udp_response,
    _parsed_summary,
    _udp_payload,
)
from scanner.platform.network.protocols import detect as detect_service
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


# -- UDP probes ------------------------------------------------------------------

def test_udp_payloads():
    import struct as _struct

    dhcp = _udp_payload(67)
    assert len(dhcp) >= 300 and dhcp[0] == 1
    assert dhcp[236:240] == b"\x63\x82\x53\x63"

    assert _udp_payload(69) == b"\x00\x01test\x00octet\x00"

    nb = _udp_payload(137)
    assert _struct.unpack("!H", nb[4:6])[0] == 1  # QDCOUNT
    assert nb[-4:] == b"\x00\x21\x00\x01"  # NBSTAT / IN

    ike = _udp_payload(500)
    assert ike[16] == 4 and ike[18] == 2  # SA payload, IKE exchange
    assert int.from_bytes(ike[24:28], "big") == len(ike)
    assert _udp_payload(4500) == ike

    rip = _udp_payload(520)
    assert rip[:4] == b"\x01\x02\x00\x00" and len(rip) == 24

    assert _udp_payload(1900).startswith(b"M-SEARCH * HTTP/1.1")
    assert _udp_payload(5060).startswith(b"OPTIONS sip:")

    mdns = _udp_payload(5353)
    assert b"_dns-sd" in mdns and mdns[-4:] == b"\x00\x0c\x00\x01"  # PTR

    assert _udp_payload(53) and _udp_payload(123) and _udp_payload(161)
    assert _udp_payload(9999) == b""


# -- OS hints ---------------------------------------------------------------------

def test_os_hint_detection():
    assert detect_service(
        80, "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0")["os_hint"] == "windows"
    assert "windows-iis" in detect_service(
        80, "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0")["hints"]
    assert detect_service(
        22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")["os_hint"] == "linux"
    assert detect_service(
        22, "SSH-2.0-Cisco-1.25")["os_hint"] == "network-device"
    assert detect_service(22, "SSH-2.0-OpenSSH_8.9p1")["os_hint"] == ""
    assert detect_service(
        443, "HTTP/1.1 200 OK\r\nServer: nginx")["os_hint"] == ""


def test_os_hint_ignores_body_text_and_substrings():
    # OS words in non-identity headers / body text prove nothing.
    assert detect_service(
        80, "HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Note: linux box"
    )["os_hint"] == ""
    assert detect_service(
        80, "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nWelcome to windowsill"
    )["os_hint"] == ""
    # Needles inside unrelated words do not match (word boundaries).
    assert detect_service(
        22, "SSH-2.0-OpenSSH_8.9p1 windowsill")["os_hint"] == ""
    # Identity header values still count, as whole tokens.
    assert detect_service(
        80, "HTTP/1.1 200 OK\r\nServer: Apache/2.4 (Debian)"
    )["os_hint"] == "linux"


def test_udp_numeric_version_not_extracted():
    banner = "garbage 192.168.1.50 here"
    assert detect_service(67, banner, protocol="udp")["version"] == ""
    assert detect_service(67, banner, protocol="tcp")["version"] != ""


def test_sip_probe_uses_target_host():
    payload = _udp_payload(5060, host="10.0.0.5")
    assert payload.startswith(b"OPTIONS sip:probe@10.0.0.5 ")
    assert b"sip:probe@10.0.0.5" in payload
    assert b"example.com" not in payload
    assert b"example.com" not in _udp_payload(5060)
    assert b"[::1]" in _udp_payload(5060, host="::1")


def _dhcp_offer() -> bytes:
    pkt = bytearray(_udp_payload(67))
    pkt[0] = 2  # BOOTREPLY
    pkt[16:20] = bytes([192, 168, 1, 50])  # yiaddr
    opts = (b"\x35\x01\x02"                # message type: offer
            b"\x36\x04\xc0\xa8\x01\x01"    # server id
            b"\x33\x04\x00\x00\x0e\x10"    # lease 3600
            b"\x01\x04\xff\xff\xff\x00"    # subnet
            b"\x03\x04\xc0\xa8\x01\x01"    # router
            b"\x06\x04\x08\x08\x08\x08"    # dns
            b"\x0c\x04host"                # hostname
            b"\xff")
    return bytes(pkt[:240]) + opts


def test_parse_dhcp_offer():
    parsed = _parse_udp_response(67, _dhcp_offer())
    assert parsed["message"] == "offer"
    assert parsed["yiaddr"] == "192.168.1.50"
    assert parsed["server_id"] == "192.168.1.1"
    assert parsed["lease_seconds"] == 3600
    assert parsed["router"] == "192.168.1.1"
    assert parsed["dns"] == ["8.8.8.8"]
    assert parsed["hostname"] == "host"
    summary = _parsed_summary(67, parsed)
    assert "yiaddr=192.168.1.50" in summary
    assert _parse_udp_response(67, b"short") == {}


def test_parse_ssdp_response():
    text = ("HTTP/1.1 200 OK\r\n"
            "SERVER: Linux/3.14 UPnP/1.0 ExampleRoot/1.0\r\n"
            "LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n"
            "ST: upnp:rootdevice\r\n\r\n")
    parsed = _parse_udp_response(1900, text.encode())
    assert parsed["server"].startswith("Linux/")
    assert parsed["location"].endswith("/rootDesc.xml")
    assert parsed["st"] == "upnp:rootdevice"


def test_parse_sip_response():
    text = ("SIP/2.0 200 OK\r\n"
            "Server: ExamplePBX-2.0\r\n"
            'WWW-Authenticate: Digest realm="pbx.example.com"\r\n'
            "Allow: INVITE, ACK\r\n\r\n")
    parsed = _parse_udp_response(5060, text.encode())
    assert parsed["server"] == "ExamplePBX-2.0"
    assert parsed["realm"] == "pbx.example.com"
    assert "INVITE" in parsed["allow"]


def test_parse_ike_response():
    header = (b"\x01\x02\x03\x04\x05\x06\x07\x08" + b"\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
              + bytes([34, 0x10, 2, 0]) + struct.pack("!I", 0)
              + struct.pack("!I", 28))
    parsed = _parse_udp_response(500, header)
    assert parsed["exchange"] == "main-mode"
    assert parsed["version"] == 1
    assert parsed["next_payload"] == 34
    assert _parse_udp_response(500, b"\x00" * 10) == {}


def test_parse_netbios_nbstat():
    rdata = (bytes([2])
             + b"HOSTNAME       " + b"\x00\x00\x00"
             + b"FILESRV        " + b"\x20\x00\x00")
    assert len(rdata) == 1 + 36
    answer = (b"\xc0\x0c"
              + struct.pack("!HHIH", 0x21, 1, 3600, len(rdata)) + rdata)
    packet = struct.pack("!HHHHHH", 0x1234, 0x8500, 0, 1, 0, 0) + answer
    parsed = _parse_udp_response(137, packet)
    assert parsed["names"] == ["HOSTNAME<00>", "FILESRV<20>"]


def test_parse_rip_response():
    entry = struct.pack("!HH", 2, 0) + bytes([10, 0, 0, 0]) + b"\x00" * 8 \
        + struct.pack("!I", 1)
    packet = b"\x02\x02\x00\x00" + entry
    parsed = _parse_udp_response(520, packet)
    assert parsed["routes"] == 1
    assert parsed["sample_network"] == "10.0.0.0"


# -- persistent event sink + bounded history ---------------------------------------

def test_event_bus_history_bounded():
    bus = NetworkEventBus(_history_size=2)
    for i in range(3):
        bus.emit(NetworkEvent(kind="port_discovered", program_id=1,
                              asset="a.example.com", data={"i": i}))
    assert [e.data["i"] for e in bus.recent()] == [2, 1]
    assert bus.recent(kind="service_identified") == []


def test_timeline_sink_persists_without_duplicates():
    db, pid = _db()
    bus = NetworkEventBus()

    def connector(ip, port, timeout):
        if port == 80:
            return {"banner": "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0",
                    "tls": {}, "response_hash": "iis", "error": ""}
        return {"banner": "", "tls": {}, "response_hash": "", "error": "closed"}

    engine = NetworkScanner.for_program(
        db, pid, dict(CFG), connector=connector)
    engine.events = bus
    asyncio.run(engine.collect("www.example.com"))

    timeline = db.list_network_timeline(pid)
    kinds = [t["event"] for t in timeline]
    assert kinds.count("port_observed") == 1  # scanner-written, not duplicated
    assert kinds.count("service_identified") == 1  # sink-written
    assert "host_discovered" in kinds
    assert "discovery_completed" in kinds

    ident = bus.recent("service_identified")
    assert ident and ident[0].data["os_hint"] == "windows"
    row = next(t for t in timeline if t["event"] == "service_identified")
    assert "os=windows" in (row.get("new_value") or "")

    sink = attach_timeline_sink(bus, db, key=pid)
    assert sink is not None
    assert attach_timeline_sink(bus, db, key=pid) is sink  # idempotent
    db.close()


def test_timeline_sink_pruned_when_db_dies(tmp_path):
    import gc

    bus = NetworkEventBus()
    db = Database(str(tmp_path / "sink.db"))
    pid = db.create_program("p")
    sink = attach_timeline_sink(bus, db, key=pid)
    assert sink.db is db
    db.close()
    del db
    gc.collect()
    # Weakref callback pruned the sink: no leak, no writes to a dead db.
    assert sink.db is None
    assert not bus._sinks
    delivered = bus.emit(NetworkEvent(
        HOST_DISCOVERED, pid, "x.example.com", {"ip": "1.2.3.4"}))
    assert delivered == 0
    assert bus.errors == []


def test_detach_timeline_sink_stops_persistence():
    db, pid = _db()
    bus = NetworkEventBus()
    attach_timeline_sink(bus, db, key=pid)
    assert detach_timeline_sink(bus, db, key=pid) is True
    assert detach_timeline_sink(bus, db, key=pid) is False
    bus.emit(NetworkEvent(
        HOST_DISCOVERED, pid, "x.example.com", {"ip": "1.2.3.4"}))
    assert db.list_network_timeline(pid) == []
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
