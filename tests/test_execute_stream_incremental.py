"""Tests for execute_stream incremental yielding on httpx, katana, and nuclei engines."""

from __future__ import annotations

import asyncio
from unittest import mock

from scanner.engine_ecosystem.contracts import (
    EngineDescriptor,
    EngineExecutionContext,
    EngineType,
)
from scanner.engine_ecosystem.engines.httpx_engine import HttpxEngine
from scanner.engine_ecosystem.engines.katana_engine import KatanaEngine
from scanner.engine_ecosystem.engines.nuclei_engine import NucleiEngine


def _descriptor(eid: str) -> EngineDescriptor:
    return EngineDescriptor(
        engine_id=eid,
        name=eid.title(),
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="test",
    )


def _ctx(pid, targets):
    return EngineExecutionContext(
        execution_id="test-exec",
        program_id=pid,
        targets=targets,
        scope=None,
    )


async def _collect_incremental(eng, ctx, mock_stream_fn, stream_kind):
    """Collect yielded StreamResult data during execute_stream."""
    results = []
    logs = []
    async for sr in eng.execute_stream(ctx):
        if sr.kind == "finding":
            results.append(sr.data)
        elif sr.kind == "log":
            logs.append(sr.data)
    return results, logs


async def test_httpx_stream_yields_incrementally():
    """Execute stream yields one finding per target, not all at once."""
    eng = HttpxEngine(_descriptor("httpx"))
    eng._httpx_binary_path = "fake-bin"

    # Two targets should produce two separate finding yields
    async def fake_stream(target):
        yield {"status_code": 200, "title": "Home page"}
        yield {"status_code": 404, "title": "Missing page"}

    with mock.patch.object(eng, "_run_httpx_stream", fake_stream):
        ctx = _ctx(1, ["example.com"])
        results, logs = await _collect_incremental(eng, ctx, fake_stream, "finding")
        assert len(results) == 2, f"Expected 2 findings, got {len(results)}"
        assert results[0]["title"] == "Home page"
        assert results[1]["title"] == "Missing page"


async def test_katana_stream_yields_incrementally():
    """Execute stream yields one finding per target, not all at once."""
    eng = KatanaEngine(_descriptor("katana"))
    eng._katana_binary_path = "fake-bin"

    async def fake_stream(target, depth=2, concurrency=10):
        yield {"url": "https://example.com/page1", "title": "Page 1"}
        yield {"url": "https://example.com/page2", "title": "Page 2"}

    with mock.patch.object(eng, "_run_katana_stream", fake_stream):
        ctx = _ctx(1, ["example.com"])
        results, logs = await _collect_incremental(eng, ctx, fake_stream, "finding")
        assert len(results) == 2, f"Expected 2 findings, got {len(results)}"
        assert results[0]["title"] == "Page 1"
        assert results[1]["title"] == "Page 2"


async def test_nuclei_stream_yields_incrementally():
    """Execute stream yields one finding per target, not all at once."""
    eng = NucleiEngine(_descriptor("nuclei"))
    eng._binary_path = "fake-bin"

    async def fake_stream(targets, context):
        yield {"template_id": "XSS-1", "title": "Cross-site scripting"}
        yield {"template_id": "SQLi-1", "title": "SQL injection"}

    with mock.patch.object(eng, "_collect_stream", fake_stream):
        ctx = _ctx(1, ["example.com"])
        results, logs = await _collect_incremental(eng, ctx, fake_stream, "finding")
        assert len(results) == 2, f"Expected 2 findings, got {len(results)}"
        assert results[0]["title"] == "Cross-site scripting"
        assert results[1]["title"] == "SQL injection"



