"""Tests for the httpx engine integration.

These tests use mocks so they do not require a live httpx instance.
"""

from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scanner.engine_ecosystem.contracts import (
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineStatus,
    EngineType,
)
from scanner.engine_ecosystem.engines.httpx_engine import (
    HttpxEngine,
    HttpxEngineConfig,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def httpx_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="httpx",
        name="httpx",
        version="1.13.1",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery httpx — fast HTTP probe",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def httpx_engine(httpx_descriptor) -> HttpxEngine:
    return HttpxEngine(httpx_descriptor)


# ---------------------------------------------------------------------------
# HTTPX JSON sample data
# ---------------------------------------------------------------------------


def _httpx_json_lines() -> list[dict]:
    return [
        {
            "url": "https://api.example.com/",
            "method": "GET",
            "scheme": "https",
            "host": "api.example.com",
            "port": 443,
            "path": "/",
            "status_code": 200,
            "status_line": "200 OK",
            "content_length": 1234,
            "content_type": "text/html",
            "response_time": 150,
            "raw_headers": "HTTP/1.1 200 OK\r\n...",
            "headers": {
                "server": "nginx",
                "content-type": "text/html",
                "x-frame-options": "DENY",
            },
            "title": "API Example",
            "favicon_hash": "1234567890",
            "technologies": ["Nginx", "PHP"],
            "tls": {
                "version": "TLS1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "issuer": "Let's Encrypt",
                "subject": "api.example.com",
                "sans": ["api.example.com"],
                "expiration": "2027-01-01",
            },
            "cname": "",
            "redirect_location": "",
            "redirect_chain": [],
            "body_hash": "abc123",
            "response_hash": "def456",
            "ip": "93.184.216.34",
            "asn": "AS15133",
            "is_cdn": False,
        },
        {
            "url": "http://dev.example.com/",
            "method": "GET",
            "scheme": "http",
            "host": "dev.example.com",
            "port": 80,
            "path": "/",
            "status_code": 301,
            "status_line": "301 Moved Permanently",
            "content_length": 0,
            "content_type": "text/html",
            "response_time": 80,
            "raw_headers": "HTTP/1.1 301 Moved Permanently\r\n...",
            "headers": {
                "server": "Apache",
                "location": "https://dev.example.com/",
            },
            "title": "",
            "favicon_hash": "",
            "technologies": ["Apache"],
            "tls": {},
            "cname": "",
            "redirect_location": "https://dev.example.com/",
            "redirect_chain": ["http://dev.example.com/"],
            "body_hash": "",
            "response_hash": "",
            "ip": "192.0.2.1",
            "asn": "",
            "is_cdn": False,
        },
    ]


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_httpx_config_defaults() -> None:
    cfg = HttpxEngineConfig()
    assert cfg.httpx_timeout_seconds == 30.0
    assert cfg.httpx_retries == 2
    assert cfg.httpx_rate_limit == 200
    assert cfg.httpx_threads == 50
    assert cfg.httpx_title is True
    assert cfg.httpx_technologies is True
    assert cfg.httpx_tls_probe is True
    assert cfg.httpx_cdn is True
    assert cfg.httpx_include_all is True
    assert cfg.httpx_follow_redirects is True
    assert cfg.httpx_max_redirects == 10
    assert cfg.httpx_json is True
    assert cfg.httpx_silent is True
    assert cfg.record_to_db is True
    assert cfg.confidence == 0.8


def test_httpx_config_from_engine_config() -> None:
    ec = EngineConfig(
        engine_id="httpx",
        values={
            "httpx_timeout_seconds": 60.0,
            "httpx_retries": 5,
            "httpx_rate_limit": 100,
            "httpx_threads": 100,
            "httpx_resolvers": "1.1.1.1",
            "httpx_title": False,
            "httpx_technologies": False,
            "httpx_tls_probe": False,
            "httpx_cdn": False,
            "httpx_include_all": False,
            "httpx_follow_redirects": False,
            "httpx_max_redirects": 5,
            "httpx_status_codes": "200,301",
            "httpx_json": False,
            "httpx_silent": False,
            "record_to_db": False,
            "confidence": 0.9,
        },
    )
    cfg = HttpxEngineConfig.from_engine_config(ec)
    assert cfg.httpx_timeout_seconds == 60.0
    assert cfg.httpx_retries == 5
    assert cfg.httpx_rate_limit == 100
    assert cfg.httpx_threads == 100
    assert cfg.httpx_resolvers == "1.1.1.1"
    assert cfg.httpx_title is False
    assert cfg.httpx_technologies is False
    assert cfg.httpx_tls_probe is False
    assert cfg.httpx_cdn is False
    assert cfg.httpx_include_all is False
    assert cfg.httpx_follow_redirects is False
    assert cfg.httpx_max_redirects == 5
    assert cfg.httpx_status_codes == "200,301"
    assert cfg.httpx_json is False
    assert cfg.httpx_silent is False
    assert cfg.record_to_db is False
    assert cfg.confidence == 0.9


# ---------------------------------------------------------------------------
# Lifecycle tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_install_check_no_binary(httpx_engine) -> None:
    httpx_engine._config.httpx_binary = None
    httpx_engine._httpx_binary_path = None
    with patch.object(
        httpx_engine, "_discover_httpx_binary", return_value=None
    ):
        result = await httpx_engine.install_check()
    assert result is False


@pytest.mark.asyncio
async def test_install_check_with_binary(httpx_engine, tmp_path) -> None:
    fake_binary = tmp_path / "httpx.exe"
    fake_binary.write_bytes(b"fake")
    httpx_engine._config.httpx_binary = str(fake_binary)

    with patch.object(
        httpx_engine, "_run_version", return_value="1.13.1"
    ):
        result = await httpx_engine.install_check()
    assert result is True
    assert httpx_engine._httpx_binary_path == str(fake_binary)


@pytest.mark.asyncio
async def test_health_check(httpx_engine, tmp_path) -> None:
    fake_binary = tmp_path / "httpx.exe"
    fake_binary.write_bytes(b"fake")
    httpx_engine._config.httpx_binary = str(fake_binary)
    httpx_engine._httpx_binary_path = str(fake_binary)

    with patch.object(
        httpx_engine, "_run_version", return_value="1.13.1"
    ):
        health = await httpx_engine.health_check()
    assert health.status == EngineStatus.HEALTHY


# ---------------------------------------------------------------------------
# Execution tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_no_targets(httpx_engine) -> None:
    context = EngineExecutionContext(execution_id="test-001")
    result = await httpx_engine.execute(context)
    assert result.status == "failed"
    assert "no targets provided" in result.errors


@pytest.mark.asyncio
async def test_execute_not_installed(httpx_engine) -> None:
    context = EngineExecutionContext(
        execution_id="test-002",
        targets=["example.com"],
    )
    result = await httpx_engine.execute(context)
    assert result.status == "failed"
    assert "httpx not installed" in result.errors


@pytest.mark.asyncio
async def test_execute_success(httpx_engine) -> None:
    await httpx_engine.install_check()
    httpx_engine._httpx_binary_path = "/fake/httpx"

    stdout = "\n".join(
        json.dumps(entry) for entry in _httpx_json_lines()
    )
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(stdout.encode("utf-8"), b"")
    )

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ):
        context = EngineExecutionContext(
            execution_id="test-003",
            targets=["example.com"],
        )
        result = await httpx_engine.execute(context)

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 2
    hosts = [r["target"] for r in result.raw_results]
    assert "api.example.com" in hosts
    assert "dev.example.com" in hosts
    for item in result.raw_results:
        assert item["source_engine"] == "httpx"
        assert item["discovery_method"] == "http_probe"
        assert "raw_httpx_entry" in item


@pytest.mark.asyncio
async def test_execute_timeout(httpx_engine) -> None:
    httpx_engine._httpx_binary_path = "/fake/httpx"

    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(side_effect=TimeoutError())

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ), patch.object(mock_proc, "kill", new=MagicMock()):
        context = EngineExecutionContext(
            execution_id="test-004",
            targets=["example.com"],
        )
        result = await httpx_engine.execute(context)

    assert result.status == "partial"
    assert any("timed out" in e for e in result.errors)


@pytest.mark.asyncio
async def test_execute_malformed_json(httpx_engine) -> None:
    httpx_engine._httpx_binary_path = "/fake/httpx"

    stdout = "not valid json\n{\"host\": \"good.example.com\", \"status_code\": 200}\n"
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(stdout.encode("utf-8"), b"")
    )

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ):
        context = EngineExecutionContext(
            execution_id="test-005",
            targets=["example.com"],
        )
        result = await httpx_engine.execute(context)

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    assert result.raw_results[0]["target"] == "good.example.com"


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------


def test_normalize_entry_full(httpx_engine) -> None:
    entry = _httpx_json_lines()[0]
    normalized = httpx_engine._normalize_entry(entry, "example.com")

    assert normalized["target"] == "api.example.com"
    assert normalized["hostname"] == "api.example.com"
    assert normalized["url"] == "https://api.example.com/"
    assert normalized["scheme"] == "https"
    assert normalized["protocol"] == "HTTPS"
    assert normalized["method"] == "GET"
    assert normalized["ip"] == "93.184.216.34"
    assert normalized["port"] == 443
    assert normalized["status_code"] == 200
    assert normalized["html_title"] == "API Example"
    assert normalized["technologies"] == ["Nginx", "PHP"]
    assert normalized["tls_version"] == "TLS1.3"
    assert normalized["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert normalized["tls_issuer"] == "Let's Encrypt"
    assert normalized["headers"]["server"] == "nginx"
    assert normalized["asn"] == "AS15133"
    assert normalized["is_cdn"] is False
    assert normalized["favicon_hash"] == "1234567890"
    assert normalized["source_engine"] == "httpx"
    assert normalized["discovery_method"] == "http_probe"
    assert "raw_httpx_entry" in normalized


def test_normalize_entry_redirect(httpx_engine) -> None:
    entry = _httpx_json_lines()[1]
    normalized = httpx_engine._normalize_entry(entry, "example.com")

    assert normalized["target"] == "dev.example.com"
    assert normalized["status_code"] == 301
    assert normalized["redirect_location"] == "https://dev.example.com/"
    assert normalized["redirect_chain"] == ["http://dev.example.com/"]


def test_normalize_entry_empty_host(httpx_engine) -> None:
    entry = {"status_code": 200}
    normalized = httpx_engine._normalize_entry(entry, "example.com")
    assert normalized == {}


# ---------------------------------------------------------------------------
# Command building tests
# ---------------------------------------------------------------------------


def test_build_command_defaults(httpx_engine) -> None:
    httpx_engine._httpx_binary_path = "/fake/httpx"
    cmd = httpx_engine._build_command()
    assert cmd[0] == "/fake/httpx"
    assert "-timeout" in cmd
    assert "-j" in cmd
    assert "-silent" in cmd
    assert "-title" in cmd
    assert "-td" in cmd
    assert "-tls-probe" in cmd
    assert "-cdn" in cmd
    assert "-a" not in cmd          # httpx has no -a flag
    assert "-fr" in cmd
    assert "-maxr" in cmd           # max redirects (-mr is match-regex)
    assert "-mc" not in cmd         # no status-code filter by default
    assert "-t" in cmd


# ---------------------------------------------------------------------------
# DB recording tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_record_to_database(httpx_engine, fresh_db, program_id) -> None:
    httpx_engine._db = fresh_db
    httpx_engine._program_id = program_id

    results = [
        httpx_engine._normalize_entry(
            _httpx_json_lines()[0], "example.com"
        )
    ]
    source_id = await httpx_engine._record_to_database(
        ["example.com"], results, program_id
    )

    assert source_id is not None
    sources = fresh_db.list_recon_sources(program_id)
    httpx_source = next(s for s in sources if s.get("kind") == "httpx")
    rows = fresh_db.list_recon_results(httpx_source["id"])
    assert len(rows) == 1
    assert rows[0]["asset_value"] == "api.example.com"


# ---------------------------------------------------------------------------
# Scope filtering tests
# ---------------------------------------------------------------------------


def test_filter_scope(httpx_engine) -> None:
    entries = [
        {"target": "a.example.com"},
        {"target": "evil.org"},
    ]
    scope_rules = [{"action": "allow", "type": "domain", "value": "example.com"}]
    filtered = httpx_engine._filter_scope(entries, scope_rules)
    assert len(filtered) == 1
    assert filtered[0]["target"] == "a.example.com"


# ---------------------------------------------------------------------------
# Lifecycle for all engines
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lifecycle(httpx_engine) -> None:
    await httpx_engine.install_check()
    await httpx_engine.configure(httpx_engine.config)
    await httpx_engine.start()
    health = await httpx_engine.health_check()
    assert health.status.value == "healthy"
    await httpx_engine.stop()
    await httpx_engine.shutdown()


def test_normalize_v113_json_shape(httpx_engine) -> None:
    """httpx v1.13 JSON keys (tech, header, time, host_ip) are normalized."""
    entry = {
        "url": "http://example.com/",
        "host": "example.com",
        "port": "80",
        "scheme": "http",
        "method": "GET",
        "status_code": 200,
        "title": "Home",
        "tech": ["Nginx"],
        "header": {"Content-Type": "text/html"},
        "time": "12.5ms",
        "host_ip": "93.184.216.34",
    }
    result = httpx_engine._normalize_entry(entry, "example.com")
    assert result["url"] == "http://example.com/"
    assert result["technologies"] == ["Nginx"]
    assert result["headers"]["Content-Type"] == "text/html"
    assert result["content_type"] == "text/html"
    assert result["port"] == 80
    assert result["ip"] == "93.184.216.34"
    assert abs(result["response_time"] - 0.0125) < 1e-6
