"""Bridge execution bus events to GUI WebSocket clients.

The buffered scheduler publishes events on a synchronous
:class:`ExecutionEventBus`. This bridge listens to that bus, converts each
event to a JSON-safe WebSocket message, and sends it to connected GUI clients
as ``{"type": "execution_event", "data": {...}}``.

The bus listener can run on any thread. Messages are queued on the GUI event
loop so WebSocket sends stay in publish order and never block a producer.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from datetime import datetime
from typing import Any, Callable

from ..platform.infra.execution_bus import ExecutionEvent, ExecutionEventBus

logger = logging.getLogger("enumerator.gui.execution_bridge")

EXECUTION_EVENT_MESSAGE_TYPE = "execution_event"


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    return str(value)


def execution_event_to_message(event: ExecutionEvent) -> dict[str, Any]:
    """Serialize one execution event for the GUI WebSocket."""
    return {
        "type": EXECUTION_EVENT_MESSAGE_TYPE,
        "data": {
            "run_id": event.run_id,
            "engine_id": event.engine_id,
            "sequence": event.sequence,
            "timestamp": event.timestamp.isoformat(),
            "kind": event.kind,
            "data": _json_safe(event.data),
        },
    }


class ExecutionBusWebSocketBridge:
    """Forward execution bus events to a broadcaster (the GUI WebSocket)."""

    def __init__(
        self,
        bus: ExecutionEventBus,
        broadcast: Callable[[dict[str, Any]], Any],
        *,
        buffer: Any = None,
        max_queue: int = 1024,
    ) -> None:
        self.bus = bus
        self._broadcast = broadcast
        self._buffer = buffer
        self._max_queue = max(1, int(max_queue))
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue[dict[str, Any]] | None = None
        self._task: asyncio.Task[None] | None = None
        self._listener_id: int | None = None

    @property
    def running(self) -> bool:
        return self._listener_id is not None

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Attach the bus listener and start the send task."""
        if self._listener_id is not None:
            return
        self._loop = loop or asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=self._max_queue)
        self._listener_id = self.bus.add_listener(self._on_event)
        self._task = self._loop.create_task(self._drain())

    def stop(self) -> None:
        """Detach from the bus and cancel the send task."""
        if self._listener_id is not None:
            self.bus.remove_listener(self._listener_id)
            self._listener_id = None
        if self._task is not None:
            self._task.cancel()
            self._task = None
        self._queue = None
        self._loop = None

    def _on_event(self, event: ExecutionEvent) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(self._enqueue_event, event)
        except RuntimeError:
            # Loop closed between the check and the call.
            pass

    def _canonical_event(self, event: ExecutionEvent) -> ExecutionEvent:
        """Return the buffered event carrying the canonical sequence."""
        buffer = self._buffer
        if buffer is None:
            return event
        lookup = getattr(buffer, "canonical_for", None)
        if lookup is None:
            return event
        canonical = lookup(event)
        return canonical if canonical is not None else event

    def _enqueue_event(self, event: ExecutionEvent) -> None:
        message = execution_event_to_message(self._canonical_event(event))
        self._enqueue(message)

    def _enqueue(self, message: dict[str, Any]) -> None:
        queue = self._queue
        if queue is None:
            return
        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            # Under load keep the newest events: drop the oldest queued one.
            with contextlib.suppress(asyncio.QueueEmpty):
                queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(message)

    async def _drain(self) -> None:
        queue = self._queue
        if queue is None:
            return
        try:
            while True:
                message = await queue.get()
                try:
                    result = self._broadcast(message)
                    if asyncio.iscoroutine(result):
                        await result
                except Exception:  # noqa: BLE001
                    logger.debug("execution websocket broadcast failed", exc_info=True)
        except asyncio.CancelledError:
            return


__all__ = [
    "EXECUTION_EVENT_MESSAGE_TYPE",
    "ExecutionBusWebSocketBridge",
    "execution_event_to_message",
]
