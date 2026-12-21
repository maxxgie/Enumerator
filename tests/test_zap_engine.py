"""Tests for the OWASP ZAP engine integration.

These tests use mocks so they do not require a live ZAP instance.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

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
from scanner.engine_ecosystem.engines.zap_engine import (
    ZapEngine,
    ZapEngineConfig,
    ZapScanProgress,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def zap_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="zap",
        name="OWASP ZAP",
        version="2.17.1",
        engine_type=EngineType.DAST,
        description="OWASP Zed Attack Proxy — web application security scanner",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.PASSIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def zap_engine(zap_descriptor) -> ZapEngine:
    return ZapEngine(zap_descriptor)


# ---------------------------------------------------------------------------
# Configuration tests
# ---------------------------------------------------------------------------


def test_zap_config_defaults() -> None:
    cfg = ZapEngineConfig()
    assert cfg.zap_host == "127.0.0.1"
    assert cfg.zap_port == 8080
    assert cfg.enable_spider is True
    assert cfg.enable_ajax_spider is False
    assert cfg.enable_active_scan is True
    assert cfg.scan_policy_name == "Default Policy"
    assert cfg.record_to_db is True


def test_zap_config_from_engine_config() -> None:
    ec = EngineConfig(
        engine_id="zap",
        values={
            "zap_port": 8090,
            "enable_active_scan": False,
            "scan_policy_name": "Custom Policy",
        },
    )
    cfg = ZapEngineConfig.from_engine_config(ec)
    assert cfg.zap_port == 8090
    assert cfg.enable_active_scan is False
    assert cfg.scan_policy_name == "Custom Policy"


# ---------------------------------------------------------------------------
# Install check / discovery tests
# ---------------------------------------------------------------------------


def test_install_check_detects_bundled_zap(zap_engine) -> None:
    """install_check should find the bundled ZAP binary."""
    result = asyncio.run(zap_engine.install_check())
    assert result is True
    assert zap_engine._zap_binary_path is not None
    assert "ZAP_2.17.1" in zap_engine._zap_binary_path
    assert zap_engine.status == EngineStatus.HEALTHY


# ---------------------------------------------------------------------------
# Lifecycle tests (mocked)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_start_health_stop_cycle(zap_engine) -> None:
    """Full start -> health -> stop cycle with mocked subprocess/API."""
    await zap_engine.install_check()

    # Mock the subprocess and HTTP client
    mock_process = MagicMock()
    mock_process.returncode = None
    mock_process.stderr = AsyncMock()
    mock_process.stderr.read.return_value = b""
    mock_process.wait = AsyncMock()

    mock_client = AsyncMock()
    mock_client.get = AsyncMock()
    mock_client.post = AsyncMock()
    mock_client.get.return_value.json.return_value = "2.17.1"
    mock_client.get.return_value.raise_for_status = MagicMock()
    mock_client.post.return_value.json.return_value = {}
    mock_client.post.return_value.raise_for_status = MagicMock()
    mock_client.aclose = AsyncMock()

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_process
    ), patch("httpx.AsyncClient", return_value=mock_client):
        await zap_engine.start()

    assert zap_engine.status in (
        EngineStatus.HEALTHY,
        EngineStatus.STARTED,
    )

    # Health check
    health = await zap_engine.health_check()
    assert health.status == EngineStatus.HEALTHY

    # Stop
    await zap_engine.stop()
    assert zap_engine._process is None
    assert zap_engine._client is None


@pytest.mark.asyncio
async def test_restart(zap_engine) -> None:
    """restart should stop then start the engine."""
    await zap_engine.install_check()

    mock_process = MagicMock()
    mock_process.returncode = None
    mock_process.stderr = AsyncMock()
    mock_process.stderr.read.return_value = b""
    mock_process.wait = AsyncMock()

    mock_client = AsyncMock()
    mock_client.get = AsyncMock()
    mock_client.post = AsyncMock()
    mock_client.get.return_value.json.return_value = "2.17.1"
    mock_client.get.return_value.raise_for_status = MagicMock()
    mock_client.post.return_value.json.return_value = {}
    mock_client.post.return_value.raise_for_status = MagicMock()
    mock_client.aclose = AsyncMock()

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_process
    ), patch("httpx.AsyncClient", return_value=mock_client):
        await zap_engine.start()
        await zap_engine.restart()

    assert zap_engine.status in (
        EngineStatus.HEALTHY,
        EngineStatus.STARTED,
    )


# ---------------------------------------------------------------------------
# Execute / scan tests (mocked)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_no_targets(zap_engine) -> None:
    """execute with no targets should return a failed result."""
    await zap_engine.install_check()
    context = EngineExecutionContext(
        execution_id="test-001",
        targets=[],
    )
    result = await zap_engine.execute(context)
    assert result.status == "failed"
    assert "no targets provided" in result.errors


@pytest.mark.asyncio
async def test_execute_not_started(zap_engine) -> None:
    """execute without starting ZAP should return a failed result."""
    await zap_engine.install_check()
    context = EngineExecutionContext(
        execution_id="test-001",
        targets=["http://example.com"],
    )
    result = await zap_engine.execute(context)
    assert result.status == "failed"
    assert "ZAP not started" in result.errors


@pytest.mark.asyncio
async def test_execute_success(zap_engine) -> None:
    """execute should run spider + active scan and collect alerts."""
    await zap_engine.install_check()

    mock_process = MagicMock()
    mock_process.returncode = None
    mock_process.stderr = AsyncMock()
    mock_process.stderr.read.return_value = b""
    mock_process.wait = AsyncMock()

    # Mock HTTP responses for the full scan flow
    responses = {
        "/JSON/core/view/version/": "2.17.1",
        "/JSON/spider/action/scan/": {"scan": "0"},
        "/JSON/spider/view/status/": {"status": "100"},
        "/JSON/ascan/action/scan/": {"scan": "1"},
        "/JSON/ascan/view/status/": {"status": "100"},
        "/JSON/alert/view/alerts/": {
            "alerts": [
                {
                    "id": "1",
                    "alert": "Cross Site Scripting",
                    "description": "XSS found",
                    "risk": "3",
                    "confidence": "2",
                    "cweid": "79",
                    "url": "http://example.com/search",
                    "evidence": "<script>alert(1)</script>",
                }
            ]
        },
        "/JSON/core/action/shutdown/": "OK",
    }

    async def mock_get(path, params=None):
        resp = MagicMock()
        resp.raise_for_status = MagicMock()
        data = responses.get(path, {})
        if isinstance(data, str):
            resp.json.return_value = data
        else:
            resp.json.return_value = data
        return resp

    mock_client = AsyncMock()
    mock_client.get = mock_get
    mock_client.aclose = AsyncMock()

    with patch.object(
        asyncio, "create_subprocess_exec", return_value=mock_process
    ), patch("httpx.AsyncClient", return_value=mock_client):
        await zap_engine.start()

        context = EngineExecutionContext(
            execution_id="test-002",
            targets=["http://example.com"],
            mode="active",
        )
        result = await zap_engine.execute(context)

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 1
    alert = result.raw_results[0]
    assert alert["title"] == "Cross Site Scripting"
    assert alert["severity"] == "high"
    assert alert["confidence"] == "high"
    assert alert["source_engine"] == "zap"
    assert alert["cwe"] == "79"

    await zap_engine.stop()


# ---------------------------------------------------------------------------
# Normalization tests
# ---------------------------------------------------------------------------


def test_normalize_alert(zap_engine) -> None:
    """_normalize_alert should convert ZAP alert to finding dict."""
    zap_alert = {
        "id": "42",
        "alert": "SQL Injection",
        "description": "SQLi found in parameter",
        "risk": "3",
        "confidence": "3",
        "cweid": "89",
        "url": "http://example.com/login",
        "evidence": "' OR '1'='1",
    }
    result = zap_engine._normalize_alert(zap_alert, "http://example.com")
    assert result["title"] == "SQL Injection"
    assert result["severity"] == "high"
    assert result["confidence"] == "confirmed"
    assert result["confidence_score"] == 1.0
    assert result["cwe"] == "89"
    assert result["evidence"] == "' OR '1'='1"
    assert result["source_engine"] == "zap"
    assert result["raw_zap_alert"] == zap_alert


def test_zap_confidence_mapping() -> None:
    """ZAP confidence levels should map correctly."""
    assert ZapEngine._zap_confidence_to_level("0") == "low"
    assert ZapEngine._zap_confidence_to_level("1") == "medium"
    assert ZapEngine._zap_confidence_to_level("2") == "high"
    assert ZapEngine._zap_confidence_to_level("3") == "confirmed"
    assert ZapEngine._zap_confidence_to_level("99") == "low"

    assert ZapEngine._zap_confidence_score("0") == 0.25
    assert ZapEngine._zap_confidence_score("3") == 1.0


# ---------------------------------------------------------------------------
# Progress callback tests
# ---------------------------------------------------------------------------


def test_progress_callbacks(zap_engine) -> None:
    """Progress callbacks should be emitted during scans."""
    calls = []

    def cb(progress: ZapScanProgress) -> None:
        calls.append(progress)

    zap_engine.add_progress_callback(cb)

    prog = ZapScanProgress(
        target="http://example.com",
        phase="spider",
        progress=50.0,
        message="Spider running",
    )
    zap_engine._emit_progress(prog)

    assert len(calls) == 1
    assert calls[0].phase == "spider"
    assert calls[0].progress == 50.0


# ---------------------------------------------------------------------------
# Engine manager integration
# ---------------------------------------------------------------------------


def test_register_with_manager(zap_engine) -> None:
    """ZAP engine should register with EngineManager."""
    from scanner.engine_ecosystem.manager import EngineManager

    manager = EngineManager()
    reg = manager.register_engine(zap_engine, tags={"dast", "web"}, priority=10)
    assert reg.engine.engine_id == "zap"
    assert reg.enabled is True
    assert reg.priority == 10
    assert manager.get_engine("zap") is zap_engine


# ---------------------------------------------------------------------------
# Error handling tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_start_failure_handled(zap_engine) -> None:
    """Start failure should not crash Enumerator."""
    await zap_engine.install_check()

    with patch.object(
        asyncio,
        "create_subprocess_exec",
        side_effect=FileNotFoundError("binary not found"),
    ):
        with pytest.raises(RuntimeError, match="ZAP binary not executable"):
            await zap_engine.start()

    # Engine should still be usable
    assert zap_engine.status != EngineStatus.HEALTHY


# ---------------------------------------------------------------------------
# Orchestrator integration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_orchestrator_integration(zap_engine) -> None:
    """ZAP results should flow through the orchestrator normalization."""
    from scanner.engine_ecosystem.intelligence_layer import IntelligenceLayer
    from scanner.engine_ecosystem.manager import EngineManager
    from scanner.engine_ecosystem.orchestrator import (
        DetectionOrchestrator,
    )
    from scanner.engine_ecosystem.validation_framework import ValidationFramework

    manager = EngineManager()
    manager.register_engine(zap_engine)

    # Mock the engine execute to return a known result
    mock_result = EngineExecutionResult(
        execution_id="test-003",
        engine_id="zap",
        status="completed",
        targets_scanned=1,
        raw_results=[
            {
                "result_id": "1",
                "title": "Test Finding",
                "description": "A test finding",
                "target": "http://example.com/page",
                "endpoint": "http://example.com/page",
                "severity": "medium",
                "confidence": "high",
                "confidence_score": 0.75,
                "vuln_class": "",
                "cwe": "",
                "evidence": "test evidence",
                "source_engine": "zap",
                "raw_zap_alert": {},
            }
        ],
        errors=[],
    )

    async def mock_execute(context):
        return mock_result

    # Mock all engine lifecycle methods to avoid needing a real ZAP process
    async def mock_start() -> None:
        zap_engine._health.mark_healthy("Mock ZAP ready")

    async def mock_health() -> EngineHealth:
        return zap_engine._health

    async def mock_install_check() -> bool:
        zap_engine._zap_binary_path = "/mock/zap.bat"
        return True

    async def mock_configure(config: EngineConfig) -> None:
        zap_engine.config = config

    # Test the orchestrator normalization directly with a mock engine result

    orchestrator = DetectionOrchestrator(
        manager,
        intelligence=IntelligenceLayer(),
        validation=ValidationFramework(),
    )

    # Create a mock engine result with ZAP-style normalized findings
    mock_engine_result = EngineExecutionResult(
        execution_id="test-003",
        engine_id="zap",
        status="completed",
        targets_scanned=1,
        raw_results=[
            {
                "result_id": "1",
                "title": "Test Finding",
                "description": "A test finding from ZAP",
                "target": "http://example.com/page",
                "endpoint": "http://example.com/page",
                "severity": "medium",
                "confidence": "high",
                "confidence_score": 0.75,
                "vuln_class": "",
                "cwe": "",
                "evidence": "test evidence",
                "source_engine": "zap",
                "raw_zap_alert": {},
            }
        ],
        errors=[],
    )

    # Use the orchestrator's normalization directly
    normalized = orchestrator._normalize(mock_engine_result, zap_engine)
    assert len(normalized) == 1
    finding = normalized[0]
    assert finding.title == "Test Finding"
    assert finding.engine_id == "zap"
    assert finding.severity.value == "medium"

    # Feed into intelligence layer
    orchestrator.intelligence.register_results(normalized)
    report = orchestrator.intelligence.correlate(normalized)
    assert len(report.clusters) >= 1
