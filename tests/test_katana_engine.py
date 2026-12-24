"""Tests for the Katana engine integration.

These tests use mocks so they do not require a live Katana instance.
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
from scanner.engine_ecosystem.engines.katana_engine import (
    KatanaEngine,
    KatanaEngineConfig,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def katana_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="katana",
        name="Katana",
        version="1.9.0",
        engine_type=EngineType.CRAWL,
        description="ProjectDiscovery Katana — fast web crawler",
        capabilities=frozenset({
            EngineCapability.TARGET_SCOPING,
            EngineCapability.ACTIVE_SCAN,
            EngineCapability.RESULT_NORMALIZATION,
            EngineCapability.BATCH_RESULTS,
        }),
    )


@pytest.fixture
def katana_engine(katana_descriptor) -> KatanaEngine:
    return KatanaEngine(katana_descriptor)


# ---------------------------------------------------------------------------
# Sample Katana JSON output
# ---------------------------------------------------------------------------


def _katana_json_lines() -> list[dict]:
    return [
        {
            "url": "http://example.com/",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/",
            "status_code": 200,
            "content_type": "text/html",
            "content_length": 1024,
            "response_time": 0.05,
            "body_hash": "abc123",
            "headers": {"content-type": "text/html"},
            "depth": 0,
            "source": "seed",
        },
        {
            "url": "http://example.com/about",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/about",
            "status_code": 200,
            "content_type": "text/html",
            "content_length": 2048,
            "response_time": 0.12,
            "body_hash": "def456",
            "headers": {"content-type": "text/html"},
            "depth": 1,
            "source": "link",
        },
        {
            "url": "http://example.com/api/users",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/api/users",
            "status_code": 200,
            "content_type": "application/json",
            "content_length": 512,
            "response_time": 0.08,
            "body_hash": "ghi789",
            "headers": {"content-type": "application/json"},
            "depth": 1,
            "source": "link",
        },
        {
            "url": "http://example.com/login",
            "method": "POST",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/login",
            "status_code": 200,
            "content_type": "text/html",
            "content_length": 3072,
            "response_time": 0.15,
            "body_hash": "jkl012",
            "headers": {"content-type": "text/html"},
            "depth": 1,
            "source": "form",
        },
        {
            "url": "http://example.com/assets/app.js",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/assets/app.js",
            "status_code": 200,
            "content_type": "application/javascript",
            "content_length": 4096,
            "response_time": 0.03,
            "body_hash": "mno345",
            "headers": {"content-type": "application/javascript"},
            "depth": 1,
            "source": "javascript",
        },
        {
            "url": "http://example.com/search?q=test",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/search",
            "status_code": 200,
            "content_type": "text/html",
            "content_length": 1536,
            "response_time": 0.07,
            "body_hash": "pqr678",
            "headers": {"content-type": "text/html"},
            "depth": 1,
            "source": "link",
        },
    ]


# ---------------------------------------------------------------------------
# install_check
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_install_check_binary_not_configured(katana_engine, monkeypatch):
    """install_check returns False when no Katana binary is available."""
    monkeypatch.setattr(
        katana_engine, "_discover_katana_binary", lambda: None
    )
    result = await katana_engine.install_check()
    assert result is False
    assert katana_engine.status == EngineStatus.UNHEALTHY


@pytest.mark.asyncio
async def test_install_check_bundled_binary(katana_engine, tmp_path, monkeypatch):
    """install_check finds the bundled katana.exe at engines/katana/."""
    fake_binary = tmp_path / "katana.exe"
    fake_binary.write_text("")
    monkeypatch.setattr(
        katana_engine, "_bundled_katana_binary",
        lambda: str(fake_binary),
    )
    result = await katana_engine.install_check()
    assert result is True
    assert katana_engine.status == EngineStatus.HEALTHY
    assert katana_engine._katana_binary_path is not None


# ---------------------------------------------------------------------------
# configure
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_configure_applies_defaults(katana_engine, katana_descriptor):
    """configure() applies default configuration values."""
    config = EngineConfig(engine_id="katana")
    await katana_engine.configure(config)
    assert katana_engine._config.katana_depth == 2
    assert katana_engine._config.katana_concurrency == 10
    assert katana_engine._config.katana_json is True
    assert katana_engine._config.katana_silent is True
    assert katana_engine._config.confidence == 0.8


# ---------------------------------------------------------------------------
# _normalize_entry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_normalize_entry_url(katana_engine):
    """Normalize a Katana URL JSON entry."""
    entry = _katana_json_lines()[0]
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result is not None
    assert result["endpoint"] == "http://example.com/"
    assert result["target"] == "example.com"
    assert result["method"] == "GET"
    assert result["status_code"] == 200
    assert result["source_engine"] == "katana"
    assert result["parent"] == "http://example.com/"
    assert result["depth"] == 0


@pytest.mark.asyncio
async def test_normalize_entry_api_endpoint(katana_engine):
    """Normalize an API endpoint entry."""
    entry = _katana_json_lines()[2]
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result is not None
    assert result["is_api_endpoint"] is True
    assert result["resource_type"] == "api"


@pytest.mark.asyncio
async def test_normalize_entry_form(katana_engine):
    """Normalize a form submission entry."""
    entry = _katana_json_lines()[3]
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result is not None
    assert result["is_form"] is True
    assert result["method"] == "POST"


@pytest.mark.asyncio
async def test_normalize_entry_javascript(katana_engine):
    """Normalize a JavaScript file entry."""
    entry = _katana_json_lines()[4]
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result is not None
    assert result["is_javascript"] is True
    assert result["resource_type"] == "javascript"


@pytest.mark.asyncio
async def test_normalize_entry_with_query_params(katana_engine):
    """Normalize an entry with query parameters."""
    entry = _katana_json_lines()[5]
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result is not None
    assert "?" in result["endpoint"]


@pytest.mark.asyncio
async def test_normalize_entry_empty_url(katana_engine):
    """Normalize returns empty dict for entry without URL."""
    result = katana_engine._normalize_entry({}, "http://example.com/")
    assert result == {}


# ---------------------------------------------------------------------------
# _classify_resource
# ---------------------------------------------------------------------------


def test_classify_resource_javascript(katana_engine):
    """Classify .js files as javascript."""
    rt = KatanaEngine._classify_resource("js", "application/javascript", "/app.js")
    assert rt == "javascript"


def test_classify_resource_css(katana_engine):
    """Classify .css files as css."""
    rt = KatanaEngine._classify_resource("css", "text/css", "/style.css")
    assert rt == "css"


def test_classify_resource_image(katana_engine):
    """Classify image files as image."""
    rt = KatanaEngine._classify_resource("png", "image/png", "/logo.png")
    assert rt == "image"


def test_classify_resource_api(katana_engine):
    """Classify /api/ paths as api."""
    rt = KatanaEngine._classify_resource("", "application/json", "/api/users")
    assert rt == "api"


def test_classify_resource_page(katana_engine):
    """Classify HTML as page."""
    rt = KatanaEngine._classify_resource("html", "text/html", "/about")
    assert rt == "page"


# ---------------------------------------------------------------------------
# _classify_discovery
# ---------------------------------------------------------------------------


def test_classify_discovery_form(katana_engine):
    """Classify form source as form."""
    dm = KatanaEngine._classify_discovery("form", "POST", "page")
    assert dm == "form"


def test_classify_discovery_javascript(katana_engine):
    """Classify javascript source as javascript."""
    dm = KatanaEngine._classify_discovery("javascript", "GET", "javascript")
    assert dm == "javascript"


def test_classify_discovery_sitemap(katana_engine):
    """Classify sitemap source as sitemap."""
    dm = KatanaEngine._classify_discovery("sitemap", "GET", "page")
    assert dm == "sitemap"


def test_classify_discovery_link(katana_engine):
    """Classify default source as link."""
    dm = KatanaEngine._classify_discovery("link", "GET", "page")
    assert dm == "link"


# ---------------------------------------------------------------------------
# execute (mocked subprocess)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_no_targets(katana_engine):
    """execute() fails fast when no targets are provided."""
    ctx = EngineExecutionContext(
        execution_id="test-1",
        targets=[],
    )
    result = await katana_engine.execute(ctx)
    assert result.status == "failed"
    assert "no targets provided" in result.errors


@pytest.mark.asyncio
async def test_execute_binary_not_found(katana_engine):
    """execute() fails when Katana binary is not installed."""
    katana_engine._katana_binary_path = None
    ctx = EngineExecutionContext(
        execution_id="test-1",
        targets=["http://example.com/"],
    )
    result = await katana_engine.execute(ctx)
    assert result.status == "failed"
    assert "Katana not installed" in result.errors


@pytest.mark.asyncio
async def test_execute_success(katana_engine):
    """execute() returns normalized results when Katana runs successfully."""
    katana_engine._katana_binary_path = "katana.exe"
    lines = "\n".join(json.dumps(e) for e in _katana_json_lines())

    mock_proc = AsyncMock()
    mock_proc.returncode = 0
    mock_proc.communicate = AsyncMock(
        return_value=(lines.encode("utf-8"), b"")
    )
    async def _aiter():
        for line in lines.splitlines(keepends=True):
            yield line.encode("utf-8")
    mock_proc.stdout = _aiter()

    with patch(
        "asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=mock_proc),
    ):
        ctx = EngineExecutionContext(
            execution_id="test-1",
            targets=["http://example.com/"],
            program_id=1,
        )
        result = await katana_engine.execute(ctx)

    assert result.status == "completed"
    assert result.targets_scanned == 1
    assert len(result.raw_results) == 6
    assert result.metrics["resources_found"] == 6


@pytest.mark.asyncio
async def test_execute_timeout(katana_engine):
    """execute() reports timeout when Katana hangs."""
    katana_engine._katana_binary_path = "katana.exe"

    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(side_effect=TimeoutError())
    mock_proc.kill = AsyncMock()

    with patch(
        "asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=mock_proc),
    ):
        ctx = EngineExecutionContext(
            execution_id="test-1",
            targets=["http://example.com/"],
        )
        result = await katana_engine.execute(ctx)

    assert result.status == "partial"
    assert any("timed out" in e for e in result.errors)


@pytest.mark.asyncio
async def test_execute_nonzero_exit(katana_engine):
    """execute() reports error when Katana exits with non-zero code."""
    katana_engine._katana_binary_path = "katana.exe"

    mock_proc = AsyncMock()
    mock_proc.returncode = 1
    mock_proc.communicate = AsyncMock(
        return_value=(b"", b"Katana error")
    )
    async def _aiter():
        yield b""
    mock_proc.stdout = _aiter()

    with patch(
        "asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=mock_proc),
    ):
        ctx = EngineExecutionContext(
            execution_id="test-1",
            targets=["http://example.com/"],
        )
        result = await katana_engine.execute(ctx)

    assert result.status == "partial"
    assert any("exited with code 1" in e for e in result.errors)


# ---------------------------------------------------------------------------
# run_version (mocked)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_version(katana_engine):
    """_run_version() parses Katana's version output."""
    katana_engine._katana_binary_path = "katana.exe"

    mock_proc = AsyncMock()
    mock_proc.communicate = AsyncMock(
        return_value=(
            b"Current version: v1.9.0\n",
            b"",
        )
    )
    mock_proc.returncode = 0

    with patch(
        "asyncio.create_subprocess_exec",
        new=AsyncMock(return_value=mock_proc),
    ):
        version = await katana_engine._run_version()

    assert version == "1.9.0"


# ---------------------------------------------------------------------------
# _discover_katana_binary
# ---------------------------------------------------------------------------


def test_discover_katana_binary_configured(katana_engine, tmp_path):
    """Binary discovery uses explicitly configured path."""
    binary = tmp_path / "katana.exe"
    binary.write_text("")
    katana_engine._config.katana_binary = str(binary)
    found = katana_engine._discover_katana_binary()
    assert found == str(binary)


def test_discover_katana_binary_bundled(katana_engine, tmp_path, monkeypatch):
    """Binary discovery finds bundled engines/katana/katana.exe."""
    fake_root = tmp_path / "fixtures" / "katana"
    fake_root.mkdir(parents=True, exist_ok=True)
    (fake_root / "katana.exe").write_text("")

    monkeypatch.setattr(
        katana_engine, "_bundled_katana_binary",
        lambda: str(fake_root / "katana.exe"),
    )
    found = katana_engine._discover_katana_binary()
    assert found is not None


# ---------------------------------------------------------------------------
# Real Katana v1.x JSONL output shape (request/response nesting)
# ---------------------------------------------------------------------------


def test_normalize_entry_nested_v1_output(katana_engine):
    """Katana v1.x nests fields under request/response; normalization reads them."""
    entry = {
        "timestamp": "2026-12-23T00:00:00Z",
        "request": {
            "method": "GET",
            "endpoint": "http://example.com/search?q=hello",
            "source": "http://example.com/",
        },
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "content_length": 120,
        },
    }
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result["endpoint"] == "http://example.com/search?q=hello"
    assert result["target"] == "example.com"
    assert result["method"] == "GET"
    assert result["status_code"] == 200
    assert result["content_type"] == "text/html"
    assert result["is_api_endpoint"] is False


def test_normalize_entry_extracts_forms(katana_engine):
    """Forms emitted by Katana -fx (response.forms) are carried into the result."""
    entry = {
        "request": {"method": "GET", "endpoint": "http://example.com/"},
        "response": {
            "status_code": 200,
            "forms": [{
                "method": "POST",
                "action": "http://example.com/login",
                "enctype": "application/x-www-form-urlencoded",
                "parameters": ["user", "pass"],
            }],
        },
    }
    result = katana_engine._normalize_entry(entry, "http://example.com/")
    assert result["forms"] == [{
        "method": "POST",
        "action": "http://example.com/login",
        "enctype": "application/x-www-form-urlencoded",
        "fields": ["user", "pass"],
    }]


@pytest.mark.asyncio
async def test_record_to_database_query_params_and_forms(
    katana_engine, fresh_db, program_id, tmp_path
):
    """Crawl persistence records URLs, query params and forms without error."""
    katana_engine._db = fresh_db
    katana_engine._program_id = program_id
    katana_engine.config.values["audit_log"] = str(tmp_path / "audit.jsonl")
    entry = {
        "timestamp": "2026-12-23T00:00:00Z",
        "request": {"method": "GET", "endpoint": "http://example.com/search?q=hello"},
        "response": {
            "status_code": 200,
            "headers": {"Content-Type": "text/html"},
            "forms": [{
                "method": "POST",
                "action": "http://example.com/login",
                "parameters": ["user", "pass"],
            }],
        },
    }
    results = [katana_engine._normalize_entry(entry, "http://example.com/")]
    job_id = await katana_engine._record_to_database(
        ["http://example.com/"], results, program_id
    )
    assert job_id
    jobs = fresh_db.list_crawl_jobs(program_id)
    assert jobs[0]["status"] == "completed"
    assert jobs[0]["params"] >= 1
    assert jobs[0]["forms"] >= 1
    urls = fresh_db.list_crawl_urls(program_id)
    assert any("search?q=hello" in u["url"] for u in urls)
    params = fresh_db.list_parameters(program_id)
    assert {"q", "user", "pass"} <= {p["name"] for p in params}
    forms = fresh_db.list_crawl_forms(program_id)
    assert any(f["action"] == "http://example.com/login" for f in forms)
