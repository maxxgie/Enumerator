"""Bridge real streaming engines to the execution event bus.

This connects engines that implement ``Engine.execute_stream(context)`` with
:class:`BufferedScheduler`. Each ``StreamResult`` the engine yields becomes a
typed bus event:

- ``status``  -> :class:`RunStatus`
- ``finding`` -> :class:`StreamChunk` with the finding in ``data["finding"]``
- ``log``     -> stdout/stderr output lines become :class:`StreamChunk` events
                 with ``data["channel"]``; other logs become ``kind="log"``
- ``metric`` / ``artifact`` -> generic :class:`ExecutionEvent`

Publishing uses the bus's non-blocking ``publish``. The handler only awaits
the engine's async generator, so other runs keep making progress on the same
event loop.
"""

from __future__ import annotations

import logging
from typing import Any, AsyncIterator, Callable

from ...engine_ecosystem.contracts import (
    Engine,
    EngineExecutionContext,
    StreamResult,
)
from .execution_bus import (
    EngineDependencies,
    ExecutionEvent,
    RunStatus,
    StreamChunk,
)

logger = logging.getLogger("enumerator.infra.engine_stream_bridge")

EngineFactory = Callable[[EngineDependencies], Engine]
EngineSource = Engine | EngineFactory


def _data_dict(result: StreamResult) -> dict[str, Any]:
    data = result.data
    if data is None:
        return {}
    if isinstance(data, dict):
        return dict(data)
    return {"value": data}


def stream_result_to_events(
    result: StreamResult,
    *,
    run_id: str,
    engine_id: str,
    sequence: int,
) -> list[ExecutionEvent]:
    """Convert one engine ``StreamResult`` into bus events.

    ``sequence`` is the sequence number for the first emitted event. Extra
    events from one result (for example several stdout lines) get increments
    so the raw bus stream also stays ordered. The buffer still assigns its
    own canonical sequence numbers.
    """
    data = _data_dict(result)
    kind = result.kind

    def _base(seq: int) -> dict[str, Any]:
        return {
            "run_id": run_id,
            "engine_id": engine_id,
            "sequence": seq,
            "timestamp": result.timestamp,
        }

    if kind == "status":
        return [RunStatus(**_base(sequence), data=data)]

    if kind == "finding":
        chunk_data = {
            "channel": "stdout",
            "finding": data,
            "engine_result_kind": "finding",
        }
        return [StreamChunk(**_base(sequence), data=chunk_data)]

    if kind == "log":
        # Engine output lines (testssl stdout/stderr, CLI stream output).
        stream = data.get("stream") or data.get("channel")
        lines: list[str] = []
        if isinstance(data.get("lines"), list):
            lines = [str(line) for line in data["lines"]]
        elif "line" in data:
            lines = [str(data["line"])]
        if stream in ("stdout", "stderr") and lines:
            events: list[ExecutionEvent] = []
            for offset, line in enumerate(lines):
                chunk_data = {
                    "channel": stream,
                    "line": line,
                }
                if "target" in data:
                    chunk_data["target"] = data["target"]
                events.append(
                    StreamChunk(**_base(sequence + offset), data=chunk_data)
                )
            return events
        return [ExecutionEvent(**_base(sequence), kind="log", data=data)]

    if kind in ("metric", "artifact", "error"):
        return [ExecutionEvent(**_base(sequence), kind=kind, data=data)]

    return [ExecutionEvent(**_base(sequence), kind=kind, data=data)]


def _resolve_engine(source: EngineSource, deps: EngineDependencies) -> Engine:
    if isinstance(source, Engine):
        return source
    return source(deps)


def make_engine_handler(
    source: EngineSource,
    *,
    start_engine: bool = False,
    stop_engine: bool = False,
):
    """Build a BufferedScheduler handler for a real streaming engine.

    ``source`` is either an engine instance or a factory that receives
    :class:`EngineDependencies`. The engine's ``execute_stream`` output is
    published to the shared bus as typed events.
    """
    if not isinstance(source, Engine) and not callable(source):
        raise TypeError("source must be an Engine instance or a factory")

    async def handler(deps: EngineDependencies) -> dict[str, Any]:
        engine = _resolve_engine(source, deps)
        engine_id = engine.engine_id
        context = EngineExecutionContext(
            execution_id=deps.run_id,
            program_id=deps.program_id,
            targets=list(deps.targets),
            metadata=dict(deps.metadata),
            authorized=True,
        )
        if start_engine:
            await engine.start()
        counts = {
            "events": 0,
            "status": 0,
            "stream": 0,
            "findings": 0,
        }
        sequence = 0
        try:
            async for result in engine.execute_stream(context):
                events = stream_result_to_events(
                    result,
                    run_id=deps.run_id,
                    engine_id=engine_id,
                    sequence=sequence,
                )
                for event in events:
                    deps.event_bus.publish(event)
                    counts["events"] += 1
                    if isinstance(event, StreamChunk):
                        counts["stream"] += 1
                        if event.data.get("finding") is not None:
                            counts["findings"] += 1
                    elif isinstance(event, RunStatus):
                        counts["status"] += 1
                sequence += len(events)
        finally:
            if stop_engine:
                try:
                    await engine.stop()
                except Exception:  # pragma: no cover - defensive cleanup
                    logger.exception("failed to stop engine %s", engine_id)
        return counts

    return handler


def stream_engine(
    source: EngineSource,
    *,
    start_engine: bool = False,
    stop_engine: bool = False,
):
    """Alias for :func:`make_engine_handler`."""
    return make_engine_handler(
        source, start_engine=start_engine, stop_engine=stop_engine
    )


__all__ = [
    "EngineFactory",
    "EngineSource",
    "make_engine_handler",
    "stream_engine",
    "stream_result_to_events",
]
