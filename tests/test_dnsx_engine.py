"""Tests for the dnsx engine integration.

These tests use mocks so they do not require a live dnsx instance.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from scanner.core.db import Database
from scanner.engine_ecosystem.contracts import (
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineStatus,
    EngineType,
)
from scanner.engine_ecosystem.engines.dnsx_engine import (
    DnsxEngine,
    DnsxEngineConfig,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def dnsx_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="dnsx",
        name="dnsx",
        version="1.3.1",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery dnsx — fast DNS resolver and validator",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def dnsx_engine(dnsx_descriptor) -> DnsxEngine:
    return DnsxEngine(dnsx_descriptor)


# ---------------------------------------------------------------------------
# DNS JSON sample data
# ---------------------------------------------------------------------------


def _dnsx_json_lines() -> list[dict]:
    return [
        {
            "host": "api.example.com",
            "a": ["93.184.216.34"],
            "aaaa": [],
            "cname": [],
            "mx": [],
            "txt": [],
            "ns": [],
            "resp_status": "valid",
            "resp_code": 200,
        },
        {
            "host": "dev.example.com",
            "a": ["192.0.2.1", "198.51.100.1"],
            "aaaa": [],
            "cname": ["dev.example.com.edgekey.net"],
            "mx": [{"host": "mx1.example.com", "priority": 10}],
            "txt": ["v=spf1 include:_spf.example.com ~all"],
            "ns": ["ns1.example.com", "ns2.example.com"],
            "resp_status": "valid",
            "resp_code": 200,
        },
    ]


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_dnsx_config_defaults() -> None:
    cfg = DnsxEngineConfig()
    assert cfg.dnsx_timeout_seconds == 30.0
    assert cfg.dnsx_retries == 2
    assert cfg.dnsx_rate_limit == 200
    assert cfg.dnsx_a is True
    assert cfg.dnsx_aaaa is False
    assert cfg.dnsx_cname is False
    assert cfg.dnsx_mx is False
    assert cfg.dnsx_txt is False
    assert cfg.dnsx_ns is False
    assert cfg.dnsx_json is True
    assert cfg.dnsx_silent is True
    assert cfg.record_to_db is True
    assert cfg.confidence == 0.85


def test_dnsx_config_from_engine_config() -> None:
    ec = EngineConfig(
        engine_id="dnsx",
        values={
            "dnsx_timeout_seconds": 60.0,
            "dnsx_retries": 5,
            "dnsx_rate_limit": 100,
            "dnsx_resolvers": "1.1.1.1",
            "dnsx_a": False,
            "dnsx_aaaa": True,
            "dnsx_cname": True,
            "dnsx_mx": True,
            "dnsx_txt": True,
            "dnsx_ns": True,
            "dnsx_json": False,
            "dnsx_silent": False,
            "record_to_db": False,
            "confidence": 0.9,
        },
    )
    cfg = DnsxEngineConfig.from_engine_config(ec)
    assert cfg.dnsx_timeout_seconds == 60.0
    assert cfg.dnsx_retries == 5
    assert cfg.dnsx_rate_limit == 100
    assert cfg.dnsx_resolvers == "1.1.1.1"
    assert cfg.dnsx_a is False
    assert cfg.dnsx_aaaa is True
    assert cfg.dnsx_cname is True
    assert cfg.dnsx_mx is True
    assert cfg.dnsx_txt is True
    assert cfg.dnsx_ns is True
    assert cfg.dnsx_json is False
    assert cfg.dnsx_silent is False
    assert cfg.record_to_db is False
    assert cfg.confidence == 0.9


# ---------------------------------------------------------------------------
# Lifecycle tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_install_check_no_binary(dnsx_engine) -> None:
    """install_check should return False when no dnsx binary is found."""
    dnsx_engine._config.dnsx_binary = None
    dnsx_engine._dnsx_binary_path = None
    with patch.object(
        dnsx_engine, "_discover_dnsx_binary", return_value=None
    ):
        result = await dnsx_engine.install_check()
    assert result is False


@pytest.mark.asyncio
async def test_install_check_with_binary(dnsx_engine, tmp_path) -> None:
    """install_check should return True when dnsx binary is found."""
    fake_binary = tmp_path / "dnsx.exe"
    fake_binary.write_bytes(b"fake")
    dnsx_engine._config.dnsx_binary = str(fake_binary)

    with patch.object(
        dnsx_engine, "_run_version", return_value="1.3.1"
    ):
        result = await dnsx_engine.install_check()
    assert result is True
    assert dnsx_engine._dnsx_binary_path == str(fake_binary)


@pytest.mark.asyncio
async def test_health_check(dnsx_engine, tmp_path) -> None:
    """health_check should return a healthy report when dnsx is reachable."""
    fake_binary = tmp_path / "dnsx.exe"
    fake_binary.write_bytes(b"fake")
    dnsx_engine._config.dnsx_binary = str(fake_binary)
    dnsx_engine._dnsx_binary_path = str(fake_binary)

    with patch.object(
        dnsx_engine, "_run_version", return_value="1.3.1"
    ):
        health = await dnsx_engine.health_check()
    assert health.status == EngineStatus.HEALTHY


# ---------------------------------------------------------------------------
# Execution tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_no_targets(dnsx_engine) -> None:
    """execute without targets should return a failed result."""
    context = EngineExecutionContext(execution_id="test-001")
    result = await dnsx_engine.execute(context)
    assert result.status == "failed"
    assert "no targets provided" in result.errors


@pytest.mark.asyncio
async def test_execute_not_installed(dnsx_engine) -> None:
    """execute without dnsx installed should return a failed result."""
    context = EngineExecutionContext(
        execution_id="test-002",
        targets=["example.com"],
    )
    result = await dnsx_engine.execute(context)
    assert result.status == "failed"
    assert "dnsx not installed" in result.errors


@pytest.mark.asyncio
async def test_execute_success(dnsx_engine) -> None:
    """execute should run dnsx and parse JSON output."""
    await dnsx_engine.install_check()

    # Pretend binary is installed
    dnsx_engine._dnsx_binary_path = "/fake/dnsx"

    stdout = "\n".join(
        json.dumps(entry) for entry in _dnsx_json_lines()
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
        result = await dnsx_engine.execute(context)

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 2
    hosts = [r["target"] for r in result.raw_results]
    assert "api.example.com" in hosts
    assert "dev.example.com" in hosts
    for item in result.raw_results:
        assert item["source_engine"] == "dnsx"
        assert item["discovery_method"] == "dns_resolution"
        assert "raw_dnsx_entry" in item


@pytest.mark.asyncio
async def test_execute_timeout(dnsx_engine) -> None:
    """execute should handle dnsx timeout gracefully."""
    dnsx_engine._dnsx_binary_path = "/fake/dnsx"

    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(side_effect=TimeoutError())

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ), patch.object(mock_proc, "kill", new=MagicMock()):
        context = EngineExecutionContext(
            execution_id="test-004",
            targets=["example.com"],
        )
        result = await dnsx_engine.execute(context)

    assert result.status == "partial"
    assert any("timed out" in e for e in result.errors)


@pytest.mark.asyncio
async def test_execute_nonzero_exit(dnsx_engine) -> None:
    """execute should handle dnsx non-zero exit code."""
    dnsx_engine._dnsx_binary_path = "/fake/dnsx"

    mock_proc = AsyncMock()
    mock_proc.returncode = 1
    mock_proc.communicate = AsyncMock(
        return_value=(b"", b"error: invalid domain")
    )

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ):
        context = EngineExecutionContext(
            execution_id="test-005",
            targets=["example.com"],
        )
        result = await dnsx_engine.execute(context)

    assert result.status == "partial"
    assert any("exited with code 1" in e for e in result.errors)


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------


def test_normalize_entry(dnsx_engine) -> None:
    """_normalize_entry should convert dnsx JSON to a normalized dict."""
    entry = {
        "host": "api.example.com",
        "a": ["93.184.216.34"],
        "cname": [],
        "mx": [],
        "txt": [],
        "ns": [],
        "resp_status": "valid",
        "resp_code": 200,
    }
    result = dnsx_engine._normalize_entry(entry, "example.com")
    assert result["target"] == "api.example.com"
    assert result["endpoint"] == "api.example.com"
    assert result["source_engine"] == "dnsx"
    assert result["discovery_method"] == "dns_resolution"
    assert result["subdomain_source"] == "dnsx"
    assert result["ip"] == "93.184.216.34"
    assert result["a_records"] == ["93.184.216.34"]
    assert result["resp_status"] == "valid"
    assert result["resp_code"] == 200
    assert result["severity"] == "info"
    assert result["confidence"] == "high"
    assert result["confidence_score"] == 0.85
    assert "raw_dnsx_entry" in result


def test_normalize_entry_empty_host(dnsx_engine) -> None:
    """_normalize_entry should return empty dict for empty host."""
    entry = {"host": ""}
    result = dnsx_engine._normalize_entry(entry, "example.com")
    assert result == {}


def test_normalize_entry_multi_ip(dnsx_engine) -> None:
    """_normalize_entry should handle multiple A records."""
    entry = {
        "host": "dev.example.com",
        "a": ["192.0.2.1", "198.51.100.1"],
        "aaaa": [],
        "cname": ["dev.example.com.edgekey.net"],
        "mx": [],
        "txt": [],
        "ns": [],
        "resp_status": "valid",
        "resp_code": 200,
    }
    result = dnsx_engine._normalize_entry(entry, "example.com")
    assert result["target"] == "dev.example.com"
    assert result["ip"] == "192.0.2.1"
    assert result["a_records"] == ["192.0.2.1", "198.51.100.1"]
    assert result["cname_records"] == ["dev.example.com.edgekey.net"]


# ---------------------------------------------------------------------------
# Database persistence tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_record_to_database(fresh_db, program_id) -> None:
    """_record_to_database should persist dnsx results."""
    descriptor = EngineDescriptor(
        engine_id="dnsx", name="dnsx", version="1.3.1",
        engine_type=EngineType.RECON,
    )
    engine = DnsxEngine(descriptor, db=fresh_db, program_id=program_id)
    results = [
        engine._normalize_entry(
            {"host": "api.example.com", "a": ["93.184.216.34"],
             "resp_status": "valid", "resp_code": 200},
            "example.com",
        )
    ]
    source_id = await engine._record_to_database(
        ["example.com"], results, program_id
    )
    assert source_id is not None

    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "dnsx" for s in sources)

    source = next(s for s in sources if s.get("kind") == "dnsx")
    results_list = fresh_db.list_recon_results(source["id"])
    assert len(results_list) == 1
    assert results_list[0]["asset_value"] == "api.example.com"


# ---------------------------------------------------------------------------
# Binary discovery tests
# ---------------------------------------------------------------------------


def test_discover_dnsx_binary_from_config(dnsx_engine, tmp_path) -> None:
    """_discover_dnsx_binary should use explicitly configured path."""
    fake_binary = tmp_path / "dnsx.exe"
    fake_binary.write_bytes(b"fake")
    dnsx_engine._config.dnsx_binary = str(fake_binary)
    result = dnsx_engine._discover_dnsx_binary()
    assert result == str(fake_binary)


def test_discover_dnsx_binary_from_managed(dnsx_engine) -> None:
    """_discover_dnsx_binary should find managed binary via EngineInstaller."""
    dnsx_engine._config.dnsx_binary = None
    dnsx_engine._dnsx_binary_path = None

    with patch.object(
        dnsx_engine, "_bundled_dnsx_binary", return_value=None
    ), patch(
        "scanner.engine_ecosystem.installer.EngineInstaller"
    ) as mock_installer_cls:
        mock_installer = MagicMock()
        mock_installer.locate_binary.return_value = (
            "/managed/dnsx/dnsx.exe"
        )
        mock_installer_cls.return_value = mock_installer

        with patch.object(Path, "exists", return_value=True), patch(
            "shutil.which", return_value=None
        ):
            result = dnsx_engine._discover_dnsx_binary()
        assert result == "/managed/dnsx/dnsx.exe"


def test_discover_dnsx_binary_none(dnsx_engine) -> None:
    """_discover_dnsx_binary should return None when no binary found."""
    dnsx_engine._config.dnsx_binary = None
    dnsx_engine._dnsx_binary_path = None

    with patch.object(
        dnsx_engine, "_bundled_dnsx_binary", return_value=None
    ), patch(
        "scanner.engine_ecosystem.installer.EngineInstaller"
    ) as mock_installer_cls:
        mock_installer = MagicMock()
        mock_installer.locate_binary.return_value = None
        mock_installer_cls.return_value = mock_installer

        with patch.object(Path, "exists", return_value=False), patch(
            "shutil.which", return_value=None
        ):
            result = dnsx_engine._discover_dnsx_binary()
        assert result is None


# ---------------------------------------------------------------------------
# Run version test
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_version(dnsx_engine) -> None:
    """_run_version should parse dnsx version output."""
    dnsx_engine._dnsx_binary_path = "/fake/dnsx"

    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(
            b"  Current Version: 1.3.1\n",
            b"",
        )
    )

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ):
        version = await dnsx_engine._run_version()
    assert version == "1.3.1"
