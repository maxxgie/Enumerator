"""Execution event bus live-bridge tests for a small engine set.

This covers the first-slice contract for live streaming:
- a typed event bus
- dependency declarations
- a small set of engines that stream and react

Each engine is a minimal in-test implementation. It uses the same emit
shapes the real engines will use, so the live bridge stays authoritative.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

_IN_REPO = Path(__file__).resolve().parent.parent
if str(_IN_REPO) not in sys.path:
    sys.path.insert(0, str(_IN_REPO))

from scanner.platform.infra.execution_bus import (
    ExecutionEventBus,
    StreamChunk,
    RunStatus,
    EngineDependencies,
    create_event_bus,
)


def _run_both_live() -> dict[str, Any]:
    """One coherent live test: run both engines, then collect both channels."""

    async def _run() -> dict[str, Any]:
        bus = create_event_bus()
        run_id = "live-multi"
        deps_a = EngineDependencies(
            event_bus=bus,
            run_id=run_id,
            targets=["example.com", "testssl.sh"],
            metadata={"engine": "engine-a"},
        )
        deps_b = EngineDependencies(
            event_bus=bus,
            run_id=run_id,
            targets=["example.com", "testssl.sh"],
            metadata={"engine": "engine-b"},
        )

        async def engine_a() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            seq = 0
            bus.publish(
                RunStatus(
                    run_id=run_id,
                    engine_id="engine-a",
                    sequence=seq,
                    data={"lifecycle": "started", "engine": "engine-a", "run_id": run_id},
                )
            )
            seq += 1
            for target in deps_a.targets:
                bus.publish(
                    StreamChunk(
                        run_id=run_id,
                        engine_id="engine-a",
                        sequence=seq,
                        data={
                            "channel": "stdout",
                            "target": target,
                            "finding": {"target": target, "engine": "engine-a"},
                        },
                    )
                )
                seq += 1
                out.append({"target": target, "engine": "engine-a", "status": "ok"})
            bus.publish(
                RunStatus(
                    run_id=run_id,
                    engine_id="engine-a",
                    sequence=seq,
                    data={
                        "lifecycle": "completed",
                        "final": True,
                        "engine": "engine-a",
                        "run_id": run_id,
                    },
                )
            )
            return out

        async def engine_b() -> list[dict[str, Any]]:
            out: list[dict[str, Any]] = []
            seq = 0
            bus.publish(
                RunStatus(
                    run_id=run_id,
                    engine_id="engine-b",
                    sequence=seq,
                    data={"lifecycle": "started", "engine": "engine-b", "run_id": run_id},
                )
            )
            seq += 1
            for target in deps_b.targets:
                bus.publish(
                    StreamChunk(
                        run_id=run_id,
                        engine_id="engine-b",
                        sequence=seq,
                        data={
                            "channel": "stderr",
                            "target": target,
                            "line": f"engine-b: scanning {target}",
                        },
                    )
                )
                seq += 1
                out.append({"target": target, "engine": "engine-b", "status": "ok"})
            bus.publish(
                RunStatus(
                    run_id=run_id,
                    engine_id="engine-b",
                    sequence=seq,
                    data={
                        "lifecycle": "completed",
                        "final": True,
                        "engine": "engine-b",
                        "run_id": run_id,
                    },
                )
            )
            return out

        collect_a = bus.subscribe_filtered(
            lambda e: isinstance(e, StreamChunk)
            and e.run_id == run_id
            and e.engine_id == "engine-a"
            and e.data.get("channel") == "stdout",
            capacity=256,
        )
        collect_b = bus.subscribe_filtered(
            lambda e: isinstance(e, StreamChunk)
            and e.run_id == run_id
            and e.engine_id == "engine-b"
            and e.data.get("channel") == "stderr",
            capacity=256,
        )

        await asyncio.gather(engine_a(), engine_b())

        async def drain(q: Any, timeout: float) -> list[StreamChunk]:
            out: list[StreamChunk] = []
            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            poll = 0.05
            while loop.time() < deadline:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=poll)
                except asyncio.TimeoutError:
                    continue
                if isinstance(event, StreamChunk):
                    out.append(event)
            return out

        a_live = await asyncio.wait_for(drain(collect_a, 4.0), timeout=8.0)
        b_live = await asyncio.wait_for(drain(collect_b, 4.0), timeout=8.0)
        return {"run_id": run_id, "a": a_live, "b": b_live}

    return asyncio.run(_run())


def test_live_bridge_sees_each_engine_separately() -> None:
    live = _run_both_live()
    assert [c.data["target"] for c in live["a"]] == ["example.com", "testssl.sh"]
    assert [c.data["target"] for c in live["b"]] == ["example.com", "testssl.sh"]
    assert live["a"][0].engine_id == "engine-a"
    assert live["b"][0].engine_id == "engine-b"
    assert live["a"][0].run_id == live["run_id"]
    assert live["b"][0].run_id == live["run_id"]
    assert live["a"][0].kind == "stream"
    assert live["b"][0].kind == "stream"


def test_engine_dependencies_carry_run_id_and_bus() -> None:
    bus = create_event_bus()
    deps = EngineDependencies(
        event_bus=bus,
        run_id="live-deps",
        targets=["example.com"],
        metadata={"engine": "engine-a"},
    )
    assert deps.event_bus is bus
    assert deps.run_id == "live-deps"
    assert deps.targets == ["example.com"]
    assert deps.metadata["engine"] == "engine-a"
