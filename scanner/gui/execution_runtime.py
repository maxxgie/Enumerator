"""Helpers for routing real GUI work through the execution bus."""

from __future__ import annotations

import logging
from typing import Any, Callable
from uuid import uuid4

from ..engine_ecosystem.contracts import StreamResult
from ..platform.infra.engine_stream_bridge import stream_result_to_events
from ..platform.infra.execution_bus import ExecutionEventBus

logger = logging.getLogger("enumerator.gui.execution_runtime")

EmitFn = Callable[[str, dict[str, Any]], None]


def new_run_id(prefix: str) -> str:
    """Create a unique run id for one GUI execution."""
    return f"{prefix}-{uuid4().hex[:10]}"


def emit_engine_event(
    bus: ExecutionEventBus,
    run_id: str,
    engine_id: str,
    kind: str,
    data: dict[str, Any] | None = None,
) -> None:
    """Publish one engine-style status/log/finding/metric event on the bus.

    Reuses the engine stream bridge mapping so status becomes ``RunStatus``,
    stdout/stderr log lines and findings become ``StreamChunk`` events.
    """
    result = StreamResult(
        execution_id=run_id,
        engine_id=engine_id,
        sequence=0,
        kind=kind or "status",
        data=dict(data or {}),
    )
    events = stream_result_to_events(
        result, run_id=run_id, engine_id=engine_id, sequence=0
    )
    for event in events:
        bus.publish(event)


def make_emit(
    bus: ExecutionEventBus, run_id: str, engine_id: str
) -> EmitFn:
    """Build a safe ``emit(kind, data)`` callback for a running execution."""

    def emit(kind: str, data: dict[str, Any] | None = None) -> None:
        try:
            payload = dict(data or {})
            target_engine = str(payload.pop("_engine_id", "") or engine_id)
            emit_engine_event(bus, run_id, target_engine, kind, payload)
        except Exception:  # noqa: BLE001
            logger.debug("execution event emit failed", exc_info=True)

    return emit


__all__ = ["EmitFn", "emit_engine_event", "make_emit", "new_run_id"]
