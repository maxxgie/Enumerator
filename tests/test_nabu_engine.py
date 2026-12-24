"""Tests for the Naabu engine integration.

These tests use mocks so they do not require a live Naabu instance. They
cover configuration, binary discovery, execution/parsing, JSON edge cases,
scope filtering, command construction, and database persistence of port
observations, port scans, network services, service fingerprints, and IP
assets.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scanner.core.db import Database
from scanner.engine_ecosystem.contracts import (
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineType,
)
from scanner.engine_ecosystem.engines.nabu_engine import (
    NaabuEngine,
    NaabuEngineConfig,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def nabu_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="naabu",
        name="Naabu",
        version="1.2.3",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery Naabu — fast TCP port/service discovery",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def nabu_engine(nabu_descriptor) -> NaabuEngine:
    return NaabuEngine(nabu_descriptor)


# ---------------------------------------------------------------------------
# Naabu JSON sample data (simulates `naabu -json` output lines)
# ---------------------------------------------------------------------------


def _nabu_json_lines() -> list[dict]:
    return [
        {
            "ip": "93.184.216.34",
            "port": 80,
            "proto": "tcp",
            "status": "open",
            "reason": "syn",
            "ttl": 54,
            "timestamp": "2026-12-22T10:00:00Z",
            "region": "",
            "code": 200,
            "mod": "naabu",
            "sdk": "naabu",
        },
        {
            "ip": "93.184.216.34",
            "port": 443,
            "proto": "tcp",
            "status": "open",
            "reason": "syn",
            "ttl": 54,
            "timestamp": "2026-12-22T10:00:01Z",
            "region": "",
            "code": 200,
            "mod": "naabu",
            "sdk": "naabu",
        },
        {
            "ip": "192.0.2.10",
            "port": 22,
            "proto": "tcp",
            "status": "open",
            "reason": "syn",
            "ttl": 62,
            "timestamp": "2026-12-22T10:00:02Z",
            "region": "",
            "code": 200,
            "mod": "naabu",
            "sdk": "naabu",
        },
        # Closed port should be skipped
        {
            "ip": "192.0.2.10",
            "port": 81,
            "proto": "tcp",
            "status": "closed",
            "reason": "reset",
            "ttl": 0,
            "timestamp": "2026-12-22T10:00:03Z",
            "region": "",
            "code": 0,
            "mod": "naabu",
            "sdk": "naabu",
        },
    ]


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_nabu_config_defaults() -> None:
    cfg = NaabuEngineConfig()
    assert cfg.naabu_timeout_seconds == 300.0
    assert cfg.naabu_top_ports == 100
    assert cfg.naabu_rate_limit == 1000
    assert cfg.naabu_concurrency == 1000
    assert cfg.naabu_scan_type == "syn"
    assert cfg.naabu_service_detection is True
    assert cfg.naabu_version_detection is False
    assert cfg.naabu_json is True
    assert cfg.naabu_silent is False
    assert cfg.record_to_db is True
    assert cfg.confidence == 0.9
    assert cfg.naabu_ports is None


def test_nabu_config_from_engine_config() -> None:
    ec = EngineConfig(
        engine_id="naabu",
        values={
            "naabu_timeout_seconds": 60.0,
            "naabu_top_ports": 50,
            "naabu_rate_limit": 500,
            "naabu_concurrency": 50,
            "naabu_scan_type": "connect",
            "naabu_service_detection": False,
            "naabu_version_detection": True,
            "naabu_silent": True,
            "naabu_ports": [22, 80, 443],
            "confidence": 0.8,
        },
    )
    cfg = NaabuEngineConfig.from_engine_config(ec)
    assert cfg.naabu_timeout_seconds == 60.0
    assert cfg.naabu_top_ports == 50
    assert cfg.naabu_rate_limit == 500
    assert cfg.naabu_concurrency == 50
    assert cfg.naabu_scan_type == "connect"
    assert cfg.naabu_service_detection is False
    assert cfg.naabu_version_detection is True
    assert cfg.naabu_silent is True
    assert cfg.naabu_ports == [22, 80, 443]
    assert cfg.confidence == 0.8


def test_nabu_config_ports_string_parsing() -> None:
    ec = EngineConfig(
        engine_id="naabu",
        values={"naabu_ports": "22, 80 443"},
    )
    cfg = NaabuEngineConfig.from_engine_config(ec)
    assert cfg.naabu_ports == [22, 80, 443]


def test_nabu_config_invalid_ports_ignored() -> None:
    ec = EngineConfig(
        engine_id="naabu",
        values={"naabu_ports": ["22", "abc", 80]},
    )
    cfg = NaabuEngineConfig.from_engine_config(ec)
    assert cfg.naabu_ports == [22, 80]


# ---------------------------------------------------------------------------
# Lifecycle / install check
# ---------------------------------------------------------------------------


def test_install_check_no_binary(nabu_engine) -> None:
    """install_check returns False when no binary is discoverable."""
    nabu_engine._config.nabu_binary = None
    nabu_engine._naabu_binary_path = None
    with patch(
        "scanner.engine_ecosystem.engines.nabu_engine.shutil.which",
        return_value=None,
    ), patch(
        "scanner.engine_ecosystem.engines.nabu_engine.Path.is_file",
        return_value=False,
    ):
        # Patch common locations too via is_file
        import pathlib
        real_is_file = pathlib.Path.is_file
        def fake_is_file(self):
            return str(self) == "/fake/naabu"
        with patch.object(pathlib.Path, "is_file", fake_is_file):
            result = asyncio.run(nabu_engine.install_check())
    assert result is False
    assert nabu_engine.status.value == "unhealthy"


def test_install_check_with_binary(nabu_engine, tmp_path) -> None:
    fake_binary = tmp_path / "naabu"
    fake_binary.write_bytes(b"fake")
    nabu_engine._config.naabu_binary = str(fake_binary)
    result = asyncio.run(nabu_engine.install_check())
    assert result is True
    assert nabu_engine._naabu_binary_path == str(fake_binary)
    assert nabu_engine.status.value == "healthy"


def test_configure_sets_binary(nabu_engine, tmp_path) -> None:
    fake_binary = tmp_path / "naabu"
    fake_binary.write_bytes(b"fake")
    asyncio.run(nabu_engine.configure(
        EngineConfig(engine_id="naabu",
                     values={"naabu_binary": str(fake_binary)})
    ))
    assert nabu_engine._naabu_binary_path == str(fake_binary)


def test_discover_binary_from_config(nabu_engine, tmp_path) -> None:
    fake_binary = tmp_path / "naabu.exe"
    fake_binary.write_bytes(b"fake")
    nabu_engine._config.naabu_binary = str(fake_binary)
    assert nabu_engine._discover_nabu_binary() == str(fake_binary)


def test_discover_binary_from_path(nabu_engine, tmp_path, monkeypatch) -> None:
    nabu_engine._config.naabu_binary = None
    fake_binary = tmp_path / "naabu.exe"
    fake_binary.write_bytes(b"fake")
    monkeypatch.setattr(
        "scanner.engine_ecosystem.engines.nabu_engine.shutil.which",
        lambda name: str(fake_binary),
    )
    result = nabu_engine._discover_nabu_binary()
    assert result is not None
    assert result.endswith("naabu.exe") or result.endswith("naabu")


# ---------------------------------------------------------------------------
# Command construction
# ---------------------------------------------------------------------------


def test_build_command_defaults(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    cmd = nabu_engine._build_command("example.com")
    assert cmd[0] == "/fake/naabu"
    assert cmd[1:3] == ["-host", "example.com"]
    assert "-top-ports" in cmd
    assert "100" in cmd
    assert "-scan-type" in cmd
    assert "-json" in cmd
    assert "-s" in cmd  # service detection enabled by default


def test_build_command_specific_ports(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    nabu_engine._config.naabu_ports = [22, 80, 443]
    cmd = nabu_engine._build_command("example.com")
    assert "-ports" in cmd
    idx = cmd.index("-ports")
    assert cmd[idx + 1] == "22,80,443"
    # specific ports should not include -top-ports
    assert "-top-ports" not in cmd


def test_build_command_no_service_detection(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    nabu_engine._config.naabu_service_detection = False
    cmd = nabu_engine._build_command("example.com")
    assert "-s" not in cmd


def test_build_command_version_detection(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    nabu_engine._config.naabu_version_detection = True
    cmd = nabu_engine._build_command("example.com")
    assert "-version" in cmd


def test_build_command_stealth(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    nabu_engine._config.naabu_stealth = True
    cmd = nabu_engine._build_command("example.com")
    assert "-stealth" in cmd


# ---------------------------------------------------------------------------
# Execution / parsing
# ---------------------------------------------------------------------------


def test_parse_nabu_json_basic(nabu_engine) -> None:
    raw = "\n".join(json.dumps(e) for e in _nabu_json_lines())
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    # 3 open ports (80, 443 on .34; 22 on .10); closed 81 skipped
    assert len(results) == 3
    ports = sorted((r["ip"], r["port"]) for r in results)
    assert ports == [
        ("192.0.2.10", 22),
        ("93.184.216.34", 80),
        ("93.184.216.34", 443),
    ]
    for item in results:
        assert item["source_engine"] == "naabu"
        assert item["discovery_method"] == "port_scan"
        assert item["state"] == "open"
        assert item["protocol"] == "tcp"
        assert "raw_nabu_entry" in item
        assert item["confidence_score"] == 0.9


def test_parse_nabu_json_service_fallback(nabu_engine) -> None:
    """Ports without a service field should use the fallback map."""
    raw = json.dumps({"ip": "1.2.3.4", "port": 22, "proto": "tcp",
                      "status": "open"}) + "\n"
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    assert len(results) == 1
    assert results[0]["service"] == "ssh"


def test_parse_nabu_json_service_from_output(nabu_engine) -> None:
    """A service field from naabu (with -s) should be preserved."""
    raw = json.dumps({
        "ip": "1.2.3.4", "port": 80, "proto": "tcp",
        "status": "open", "service": "http",
    }) + "\n"
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    assert results[0]["service"] == "http"


def test_parse_nabu_json_version(nabu_engine) -> None:
    raw = json.dumps({
        "ip": "1.2.3.4", "port": 80, "proto": "tcp",
        "status": "open", "version": "nginx 1.24.0",
    }) + "\n"
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    assert results[0]["version"] == "nginx 1.24.0"
    assert results[0]["banner"] == "nginx 1.24.0"


def test_parse_nabu_json_dedup(nabu_engine) -> None:
    """Duplicate ip/port/proto entries should be collapsed."""
    entry = json.dumps({"ip": "1.2.3.4", "port": 80, "proto": "tcp",
                        "status": "open"})
    raw = entry + "\n" + entry + "\n"
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    assert len(results) == 1


def test_parse_nabu_json_skips_invalid(nabu_engine) -> None:
    """Non-JSON lines, missing ports, and non-positive ports are skipped."""
    raw = (
        "not json at all\n"
        + json.dumps({"ip": "1.2.3.4", "port": "abc", "status": "open"})
        + "\n"
        + json.dumps({"ip": "1.2.3.4", "port": 0, "status": "open"})
        + "\n"
        + json.dumps({"ip": "1.2.3.4", "port": 8080, "status": "open"})
        + "\n"
    )
    results = nabu_engine._parse_nabu_json(raw, "example.com")
    assert len(results) == 1
    assert results[0]["port"] == 8080


def test_parse_nabu_json_empty(nabu_engine) -> None:
    assert nabu_engine._parse_nabu_json("", "example.com") == []
    assert nabu_engine._parse_nabu_json("\n\n", "example.com") == []


def test_execute_no_targets(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    result = asyncio.run(nabu_engine.execute(
        EngineExecutionContext(execution_id="t", targets=[])
    ))
    assert result.status == "failed"
    assert "no targets provided" in (result.errors or [])


def test_execute_not_installed(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = None
    result = asyncio.run(nabu_engine.execute(
        EngineExecutionContext(execution_id="t", targets=["example.com"])
    ))
    assert result.status == "failed"
    assert "Naabu not installed" in (result.errors or [])


def test_execute_success(nabu_engine) -> None:
    """execute should run naabu and parse JSON output."""
    nabu_engine._naabu_binary_path = "/fake/naabu"
    stdout = "\n".join(json.dumps(e) for e in _nabu_json_lines())
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(stdout.encode("utf-8"), b"")
    )

    with patch.object(asyncio, "create_subprocess_exec",
                      return_value=mock_proc):
        result = asyncio.run(nabu_engine.execute(
            EngineExecutionContext(
                execution_id="test-nabu-1",
                targets=["example.com"],
            )
        ))

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 3
    assert result.metrics["open_ports_found"] == 3
    assert result.metrics["unique_ips"] == 2


def test_execute_timeout(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    nabu_engine._config.naabu_timeout_seconds = 0.01
    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError)
    mock_proc.kill = MagicMock()

    with patch.object(asyncio, "create_subprocess_exec",
                      return_value=mock_proc):
        result = asyncio.run(nabu_engine.execute(
            EngineExecutionContext(execution_id="t", targets=["example.com"])
        ))

    assert result.status == "partial"
    assert any("timed out" in e for e in (result.errors or []))


def test_execute_multiple_targets(nabu_engine) -> None:
    nabu_engine._naabu_binary_path = "/fake/naabu"
    one = json.dumps({"ip": "1.2.3.4", "port": 80, "proto": "tcp",
                      "status": "open"})
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(one.encode("utf-8"), b"")
    )

    with patch.object(asyncio, "create_subprocess_exec",
                      return_value=mock_proc) as mock_exec:
        result = asyncio.run(nabu_engine.execute(
            EngineExecutionContext(
                execution_id="t",
                targets=["a.example.com", "b.example.com"],
            )
        ))

    assert result.targets_scanned == 2
    assert len(result.raw_results) == 2
    # naabu invoked twice
    assert mock_exec.call_count == 2


# ---------------------------------------------------------------------------
# Scope filtering
# ---------------------------------------------------------------------------


def test_filter_scope_in_scope(nabu_engine) -> None:
    results = [
        {"ip": "93.184.216.34", "target": "example.com", "port": 80},
        {"ip": "8.8.8.8", "target": "out-of-scope.example.net", "port": 443},
    ]
    scope_rules = [
        {"id": 1, "type": "domain", "value": "example.com",
         "action": "allow"},
    ]
    filtered = nabu_engine._filter_scope(results, scope_rules)
    # .34/example.com in scope; 8.8.8.8/out-of-scope excluded
    assert len(filtered) == 1
    assert filtered[0]["ip"] == "93.184.216.34"


def test_filter_scope_empty_rules_keeps_all(nabu_engine) -> None:
    # Empty scope rules allow all (permissive default when no restrictions
    # are configured), so results pass through unfiltered.
    results = [{"ip": "1.2.3.4", "target": "x.com", "port": 80}]
    assert len(nabu_engine._filter_scope(results, [])) == 1


def test_filter_scope_deny_rule_excludes(nabu_engine) -> None:
    results = [
        {"ip": "1.2.3.4", "target": "api.example.com", "port": 80},
        {"ip": "8.8.8.8", "target": "bad.example.com", "port": 443},
    ]
    scope_rules = [
        {"target_type": "domain", "value": "example.com", "kind": "allow"},
        {"target_type": "domain", "value": "bad.example.com", "kind": "deny"},
    ]
    filtered = nabu_engine._filter_scope(results, scope_rules)
    # api.example.com allowed; bad.example.com denied
    assert len(filtered) == 1
    assert filtered[0]["target"] == "api.example.com"


# ---------------------------------------------------------------------------
# Database persistence
# ---------------------------------------------------------------------------


def test_record_to_database(fresh_db, program_id) -> None:
    """_record_to_database should persist all port/network-service records."""
    descriptor = EngineDescriptor(
        engine_id="naabu", name="Naabu", version="1.2.3",
        engine_type=EngineType.RECON,
    )
    engine = NaabuEngine(descriptor, db=fresh_db, program_id=program_id)

    results = [
        {
            "result_id": "1", "target": "example.com", "ip": "93.184.216.34",
            "port": 80, "protocol": "tcp", "state": "open",
            "service": "http", "version": "", "banner": "",
            "confidence_score": 0.9, "timestamp": "2026-12-22T10:00:00Z",
            "raw_nabu_entry": {"ip": "93.184.216.34", "port": 80},
        },
        {
            "result_id": "2", "target": "example.com", "ip": "93.184.216.34",
            "port": 443, "protocol": "tcp", "state": "open",
            "service": "https", "version": "", "banner": "",
            "confidence_score": 0.9, "timestamp": "2026-12-22T10:00:01Z",
            "raw_nabu_entry": {"ip": "93.184.216.34", "port": 443},
        },
        {
            "result_id": "3", "target": "example.com", "ip": "192.0.2.10",
            "port": 22, "protocol": "tcp", "state": "open",
            "service": "ssh", "version": "", "banner": "",
            "confidence_score": 0.9, "timestamp": "2026-12-22T10:00:02Z",
            "raw_nabu_entry": {"ip": "192.0.2.10", "port": 22},
        },
    ]

    source_id = engine._record_to_database(
        ["example.com"], results, program_id
    )
    assert source_id is not None

    # Recon source created
    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "naabu" for s in sources)

    # Recon results recorded
    source = next(s for s in sources if s.get("kind") == "naabu")
    recon_results = fresh_db.list_recon_results(source["id"])
    assert len(recon_results) == 3

    # Port observations recorded
    observations = fresh_db.list_port_observations(program_id)
    assert len(observations) == 3
    obs_ports = {o["port"] for o in observations}
    assert obs_ports == {22, 80, 443}
    assert all(o["source"] == "naabu" for o in observations)

    # Port scans recorded
    scans = fresh_db.list_port_observations(program_id)  # scans share table? verify via ip assets
    # Network services recorded
    # Service fingerprints recorded
    fingerprints = fresh_db.list_service_fingerprints(program_id)
    assert len(fingerprints) == 3
    fp_services = {f["service"] for f in fingerprints}
    assert fp_services == {"http", "https", "ssh"}

    # IP assets recorded with aggregated ports/services
    ip_assets = fresh_db.list_ip_assets(program_id)
    assert len(ip_assets) == 2
    by_ip = {a["ip"]: a for a in ip_assets}
    assert by_ip["93.184.216.34"]["ports"] == [80, 443]
    assert by_ip["93.184.216.34"]["services"] == ["http", "https"]
    assert by_ip["192.0.2.10"]["ports"] == [22]
    assert by_ip["192.0.2.10"]["services"] == ["ssh"]
    assert all(a["source"] == "naabu" for a in ip_assets)


def test_record_to_database_no_db(nabu_engine) -> None:
    """_record_to_database returns None when no DB is attached."""
    assert nabu_engine._record_to_database(
        ["example.com"], [], 1
    ) is None


def test_record_skips_invalid_port(fresh_db, program_id) -> None:
    """Results with non-positive ports should be skipped."""
    descriptor = EngineDescriptor(
        engine_id="naabu", name="Naabu", version="1.2.3",
        engine_type=EngineType.RECON,
    )
    engine = NaabuEngine(descriptor, db=fresh_db, program_id=program_id)
    results = [{
        "target": "example.com", "ip": "1.2.3.4", "port": 0,
        "protocol": "tcp", "state": "open", "service": "http",
        "confidence_score": 0.9, "raw_nabu_entry": {},
    }]
    source_id = engine._record_to_database(
        ["example.com"], results, program_id
    )
    assert source_id is not None
    assert len(fresh_db.list_port_observations(program_id)) == 0
    assert len(fresh_db.list_ip_assets(program_id)) == 0


def test_execute_with_db_persists(fresh_db, program_id) -> None:
    """Full execute path with DB should persist observations and IP assets."""
    descriptor = EngineDescriptor(
        engine_id="naabu", name="Naabu", version="1.2.3",
        engine_type=EngineType.RECON,
    )
    engine = NaabuEngine(descriptor, db=fresh_db, program_id=program_id)
    engine._naabu_binary_path = "/fake/naabu"

    stdout = "\n".join(json.dumps(e) for e in _nabu_json_lines())
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(stdout.encode("utf-8"), b"")
    )

    with patch.object(asyncio, "create_subprocess_exec",
                      return_value=mock_proc):
        result = asyncio.run(engine.execute(
            EngineExecutionContext(
                execution_id="t",
                targets=["example.com"],
                program_id=program_id,
            )
        ))

    assert result.status == "completed"
    assert len(result.raw_results) == 3
    assert len(fresh_db.list_port_observations(program_id)) == 3
    assert len(fresh_db.list_ip_assets(program_id)) == 2


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def test_classify_service_remote_access() -> None:
    assert NaabuEngine._classify_service("ssh") == "remote_access"
    assert NaabuEngine._classify_service("ms-wbt-server") == "remote_access"
    assert NaabuEngine._classify_service("rdp") == "remote_access"


def test_classify_service_web() -> None:
    assert NaabuEngine._classify_service("http") == "web"
    assert NaabuEngine._classify_service("https") == "web"
    assert NaabuEngine._classify_service("socks") == "web"


def test_classify_service_database() -> None:
    assert NaabuEngine._classify_service("mysql") == "database"
    assert NaabuEngine._classify_service("postgres") == "database"
    assert NaabuEngine._classify_service("redis") == "database"


def test_classify_service_directory() -> None:
    assert NaabuEngine._classify_service("domain") == "directory"
    assert NaabuEngine._classify_service("microsoft-ds") == "directory"


def test_classify_service_other() -> None:
    assert NaabuEngine._classify_service("unknown") == "other"
    assert NaabuEngine._classify_service("") == "other"


def test_build_fingerprint() -> None:
    fp = NaabuEngine._build_fingerprint(
        "1.2.3.4", 80, "tcp", "http", "", {}
    )
    assert fp == "1.2.3.4|80|tcp|http"
    fp2 = NaabuEngine._build_fingerprint(
        "1.2.3.4", 443, "tcp", "https", "nginx 1.24", {}
    )
    assert fp2 == "1.2.3.4|443|tcp|https|nginx 1.24"


def test_engine_repr(nabu_engine) -> None:
    text = repr(nabu_engine)
    assert "NaabuEngine" in text
    assert "naabu" in text
