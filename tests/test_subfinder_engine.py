"""Tests for the Subfinder engine integration.

These tests use mocks so they do not require a live Subfinder instance.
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
from scanner.engine_ecosystem.engines.subfinder_engine import (
    SubfinderEngine,
    SubfinderEngineConfig,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def subfinder_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="subfinder",
        name="Subfinder",
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="ProjectDiscovery Subfinder — passive subdomain enumeration",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.PASSIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def subfinder_engine(subfinder_descriptor) -> SubfinderEngine:
    return SubfinderEngine(subfinder_descriptor)


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_subfinder_config_defaults() -> None:
    cfg = SubfinderEngineConfig()
    assert cfg.subfinder_timeout_seconds == 300.0
    assert cfg.subfinder_threads == 10
    assert cfg.subfinder_silent is True
    assert cfg.subfinder_json is True
    assert cfg.subfinder_recursive is False
    assert cfg.record_to_db is True
    assert cfg.confidence == 0.75


def test_subfinder_config_from_engine_config() -> None:
    ec = EngineConfig(
        engine_id="subfinder",
        values={
            "subfinder_timeout_seconds": 600.0,
            "subfinder_threads": 20,
            "confidence": 0.9,
            "subfinder_recursive": True,
        },
    )
    cfg = SubfinderEngineConfig.from_engine_config(ec)
    assert cfg.subfinder_timeout_seconds == 600.0
    assert cfg.subfinder_threads == 20
    assert cfg.confidence == 0.9
    assert cfg.subfinder_recursive is True


# ---------------------------------------------------------------------------
# Install check / discovery tests
# ---------------------------------------------------------------------------


def test_install_check_no_binary(subfinder_engine) -> None:
    """install_check should return False when no binary is found."""
    with patch.object(
        subfinder_engine,
        "_discover_subfinder_binary",
        return_value=None,
    ):
        result = asyncio.run(subfinder_engine.install_check())
    assert result is False
    assert subfinder_engine._subfinder_binary_path is None
    assert subfinder_engine.status == EngineStatus.UNHEALTHY
    assert "not found" in subfinder_engine.health.message


def test_install_check_detects_binary(subfinder_engine) -> None:
    """install_check should return True when a binary is discoverable."""
    fake_binary = "/fake/subfinder"
    with patch.object(
        subfinder_engine,
        "_discover_subfinder_binary",
        return_value=fake_binary,
    ):
        result = asyncio.run(subfinder_engine.install_check())
        assert result is True
        assert subfinder_engine._subfinder_binary_path == fake_binary
        assert subfinder_engine.status == EngineStatus.HEALTHY


# ---------------------------------------------------------------------------
# Lifecycle tests (mocked)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_start_health_stop_cycle(subfinder_engine) -> None:
    """Full start -> health -> stop cycle with mocked subprocess."""
    # Mock install_check to pretend a binary is available
    async def mock_install_check() -> bool:
        subfinder_engine._subfinder_binary_path = "/fake/subfinder"
        return True

    with patch.object(subfinder_engine, "install_check", mock_install_check):
        await subfinder_engine.install_check()

    # Mock the version subprocess
    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(b"subfinder v1.0.0\n", b"")
    )

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ):
        await subfinder_engine.start()
        health = await subfinder_engine.health_check()

    assert subfinder_engine.status in (
        EngineStatus.HEALTHY,
        EngineStatus.STARTED,
    )
    assert health.status == EngineStatus.HEALTHY
    assert "1.0.0" in (health.metrics.get("subfinder_version", ""))

    await subfinder_engine.stop()
    assert subfinder_engine._process is None


@pytest.mark.asyncio
async def test_health_check_binary_not_configured(subfinder_engine) -> None:
    """health_check should report unhealthy when no binary configured."""
    health = await subfinder_engine.health_check()
    assert health.status == EngineStatus.UNHEALTHY


# ---------------------------------------------------------------------------
# Execute / scan tests (mocked)
# ---------------------------------------------------------------------------


def _subfinder_json_lines() -> list[dict]:
    return [
        {
            "host": "api.example.com",
            "source": "crt.sh",
            "timestamp": "2024-01-01T00:00:00Z",
        },
        {
            "host": "dev.example.com",
            "source": "virustotal",
            "timestamp": "2024-01-01T00:00:01Z",
        },
    ]


@pytest.mark.asyncio
async def test_execute_no_targets(subfinder_engine) -> None:
    """execute with no targets should return a failed result."""
    await subfinder_engine.install_check()
    context = EngineExecutionContext(
        execution_id="test-001",
        targets=[],
    )
    result = await subfinder_engine.execute(context)
    assert result.status == "failed"
    assert "no targets provided" in result.errors


@pytest.mark.asyncio
async def test_execute_not_installed(subfinder_engine) -> None:
    """execute without Subfinder installed should return a failed result."""
    context = EngineExecutionContext(
        execution_id="test-002",
        targets=["example.com"],
    )
    result = await subfinder_engine.execute(context)
    assert result.status == "failed"
    assert "Subfinder not installed" in result.errors


@pytest.mark.asyncio
async def test_execute_success(subfinder_engine) -> None:
    """execute should run Subfinder and parse JSON output."""
    await subfinder_engine.install_check()

    # Pretend binary is installed
    subfinder_engine._subfinder_binary_path = "/fake/subfinder"

    stdout = "\n".join(
        json.dumps(entry) for entry in _subfinder_json_lines()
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
        result = await subfinder_engine.execute(context)

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 2
    hosts = [r["target"] for r in result.raw_results]
    assert "api.example.com" in hosts
    assert "dev.example.com" in hosts
    for item in result.raw_results:
        assert item["source_engine"] == "subfinder"
        assert item["discovery_method"] == "passive_recon"
        assert "raw_subfinder_entry" in item


@pytest.mark.asyncio
async def test_execute_timeout(subfinder_engine) -> None:
    """execute should handle Subfinder timeout gracefully."""
    subfinder_engine._subfinder_binary_path = "/fake/subfinder"

    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(side_effect=asyncio.TimeoutError())

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_proc
    ), patch.object(mock_proc, "kill", new=MagicMock()):
        context = EngineExecutionContext(
            execution_id="test-004",
            targets=["example.com"],
        )
        result = await subfinder_engine.execute(context)

    assert result.status == "partial"
    assert any("timed out" in e for e in result.errors)


@pytest.mark.asyncio
async def test_execute_nonzero_exit(subfinder_engine) -> None:
    """execute should handle Subfinder non-zero exit code."""
    subfinder_engine._subfinder_binary_path = "/fake/subfinder"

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
        result = await subfinder_engine.execute(context)

    assert result.status == "partial"
    assert any("exited with code 1" in e for e in result.errors)


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------


def test_normalize_entry(subfinder_engine) -> None:
    """_normalize_entry should convert Subfinder JSON to a normalized dict."""
    entry = {
        "host": "api.example.com",
        "source": "crt.sh",
        "timestamp": "2024-01-01T00:00:00Z",
    }
    result = subfinder_engine._normalize_entry(entry, "example.com")
    assert result["target"] == "api.example.com"
    assert result["endpoint"] == "api.example.com"
    assert result["source_engine"] == "subfinder"
    assert result["discovery_method"] == "passive_recon"
    assert result["subdomain_source"] == "crt.sh"
    assert result["timestamp"] == "2024-01-01T00:00:00Z"
    assert result["severity"] == "info"
    assert result["confidence"] == "medium"
    assert result["asset"]["asset_type"] == "subdomain"
    assert result["asset"]["value"] == "api.example.com"
    assert result["raw_subfinder_entry"] == entry


def test_normalize_entry_empty_host() -> None:
    """_normalize_entry with empty host should return empty dict."""
    engine = SubfinderEngine(
        EngineDescriptor(
            engine_id="subfinder",
            name="Subfinder",
            version="1.0.0",
            engine_type=EngineType.RECON,
        )
    )
    result = engine._normalize_entry({"host": ""}, "example.com")
    assert result == {}


# ---------------------------------------------------------------------------
# Database persistence tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_record_to_database(fresh_db, program_id) -> None:
    """_record_to_database should persist results via Database."""
    descriptor = EngineDescriptor(
        engine_id="subfinder",
        name="Subfinder",
        version="1.0.0",
        engine_type=EngineType.RECON,
    )
    engine = SubfinderEngine(descriptor, db=fresh_db, program_id=program_id)

    results = _subfinder_json_lines()
    source_id = await engine._record_to_database(
        ["example.com"], results, program_id
    )

    assert source_id is not None
    sources = fresh_db.list_recon_sources(program_id)
    assert any(s["id"] == source_id for s in sources)
    assert any(s["kind"] == "subfinder" for s in sources)

    recon_results = fresh_db.list_recon_results(program_id, source_id=source_id)
    assert len(recon_results) == 2
    values = {r["asset_value"] for r in recon_results}
    assert "api.example.com" in values
    assert "dev.example.com" in values


# ---------------------------------------------------------------------------
# Engine manager integration
# ---------------------------------------------------------------------------


def test_register_with_manager(subfinder_engine) -> None:
    """Subfinder engine should register with EngineManager."""
    from scanner.engine_ecosystem.manager import EngineManager

    manager = EngineManager()
    reg = manager.register_engine(
        subfinder_engine, tags={"recon", "subdomain"}, priority=20
    )
    assert reg.engine.engine_id == "subfinder"
    assert reg.enabled is True
    assert reg.priority == 20
    assert manager.get_engine("subfinder") is subfinder_engine
    descriptors = manager.list_engine_descriptors()
    assert any(d.engine_id == "subfinder" for d in descriptors)


# ---------------------------------------------------------------------------
# Orchestrator integration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_orchestrator_integration(subfinder_engine) -> None:
    """Subfinder results should flow through orchestrator normalization."""
    from scanner.engine_ecosystem.intelligence_layer import IntelligenceLayer
    from scanner.engine_ecosystem.manager import EngineManager
    from scanner.engine_ecosystem.orchestrator import DetectionOrchestrator
    from scanner.engine_ecosystem.validation_framework import ValidationFramework

    manager = EngineManager()
    manager.register_engine(subfinder_engine)

    mock_result = EngineExecutionResult(
        execution_id="test-006",
        engine_id="subfinder",
        status="completed",
        targets_scanned=1,
        raw_results=[
            {
                "result_id": "1",
                "title": "Subdomain discovered: api.example.com",
                "description": "Subdomain api.example.com discovered",
                "target": "api.example.com",
                "endpoint": "api.example.com",
                "severity": "info",
                "confidence": "medium",
                "confidence_score": 0.75,
                "source_engine": "subfinder",
                "discovery_method": "passive_recon",
                "subdomain_source": "crt.sh",
                "asset": {
                    "asset_type": "subdomain",
                    "value": "api.example.com",
                },
                "raw_subfinder_entry": {},
            }
        ],
        errors=[],
    )

    orchestrator = DetectionOrchestrator(
        manager,
        intelligence=IntelligenceLayer(),
        validation=ValidationFramework(),
    )
    normalized = orchestrator._normalize(mock_result, subfinder_engine)
    assert len(normalized) == 1
    finding = normalized[0]
    assert finding.title == "Subdomain discovered: api.example.com"
    assert finding.engine_id == "subfinder"
    assert finding.severity.value == "info"

    orchestrator.intelligence.register_results(normalized)
    report = orchestrator.intelligence.correlate(normalized)
    assert len(report.clusters) >= 1


# ---------------------------------------------------------------------------
# CLI command tests
# ---------------------------------------------------------------------------


def test_cli_list_includes_subfinder() -> None:
    from click.testing import CliRunner
    from scanner.engine_ecosystem.cli import engine_list

    runner = CliRunner()
    result = runner.invoke(engine_list, [])
    assert result.exit_code == 0
    assert "subfinder" in result.output
