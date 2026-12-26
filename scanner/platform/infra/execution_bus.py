"""Execution event bus — typed events, subscriptions, and live stream routing.

This is the first slice of the execution refactor.

Scope for this slice:
- typed execution events (run lifecycle, stream items, status, errors)
- an in-process async event bus with subscription and filtering
- a small set of dependency declarations so engines and schedulers can
  declare what they need without importing each other directly

Later slices (not in this file):
- buffered scheduler
- GUI dashboard redesign
- database persistence model
- crash recovery, concurrency limits (deduplication is handled in publish)
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, AsyncIterator, Callable, cast as typing_cast

logger = logging.getLogger("enumerator.infra.execution_bus")



# ---------------------------------------------------------------------------
# Core event types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExecutionEvent:
    """One event emitted by the execution subsystem.

    Events are immutable and carry a sequence number per run so downstream
    consumers (GUI live panel, persistence, dedup, replay) can detect gaps
    and reorder if needed.
    """

    run_id: str
    engine_id: str
    sequence: int
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    kind: str = "status"  # status | stream | metric | log | error | artifact
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class StreamChunk(ExecutionEvent):
    """A streamed stdout/stderr piece or parsed stream finding."""

    kind: str = "stream"

    # Convenience accessors kept explicit for readability.
    @property
    def is_stdout(self) -> bool:
        return bool(self.data.get("channel") == "stdout")

    @property
    def is_stderr(self) -> bool:
        return bool(self.data.get("channel") == "stderr")

    @property
    def is_finding(self) -> bool:
        return bool(self.data.get("finding") is not None)


@dataclass(frozen=True)
class RunStatus(ExecutionEvent):
    """Run lifecycle / status transition."""

    kind: str = "status"

    @property
    def is_lifecycle(self) -> bool:
        return bool(self.data.get("lifecycle") is not None)

    @property
    def is_final(self) -> bool:
        return bool(self.data.get("final") is True)


# ---------------------------------------------------------------------------
# Subscription filters
# ---------------------------------------------------------------------------

EventFilter = Callable[[ExecutionEvent], bool]
"""True for events the subscriber wants to see."""

StreamFilter = Callable[[StreamChunk], bool]
"""Stream-specific filter for the live panel path."""


def event_fingerprint(event: ExecutionEvent) -> tuple:
    """Stable identity for one event, used to ignore duplicate publishes.

    Timestamps are excluded so two separately built events with the same run,
    engine, sequence, kind, and data count as the same event.
    """
    try:
        payload = json.dumps(event.data, sort_keys=True, default=str,
                             separators=(",", ":"))
    except (TypeError, ValueError):
        payload = repr(event.data)
    return (event.run_id, event.engine_id, event.sequence, event.kind,
            payload)


def run_filter(run_id: str) -> EventFilter:
    """Keep only events for one run."""

    def _(event: ExecutionEvent) -> bool:
        return event.run_id == run_id

    return _


def engine_stream_filter(engine_id: str, *, channel: str | None = None) -> StreamFilter:
    """Keep stream chunks for one engine, optionally one channel."""

    def _(chunk: StreamChunk) -> bool:
        if chunk.engine_id != engine_id:
            return False
        if channel is not None and chunk.data.get("channel") != channel:
            return False
        return True

    return _


# ---------------------------------------------------------------------------
# Event bus
# ---------------------------------------------------------------------------

class ExecutionEventBus:
    """In-process async event bus for execution events.

    This is intentionally in-process and async-first. It is the spine for
    live streaming in this refactor: engines and the buffered scheduler emit
    into it, and consumers (GUI live panel bridge, persistence, replay,
    dedup) subscribe to it.
    """

    def __init__(self, *, dedup: bool = True,
                 max_dedup_events_per_run: int = 4096) -> None:
        self._subs: list[asyncio.Queue[ExecutionEvent]] = []
        self._filtered: list[tuple[EventFilter, asyncio.Queue[ExecutionEvent]]] = []
        self._listeners: dict[int, Callable[[ExecutionEvent], None]] = {}
        self._next_listener_id = 0
        self._lock = threading.Lock()
        self._latest: dict[str, ExecutionEvent] = {}
        self._sequence: dict[str, int] = {}
        self._dedup = bool(dedup)
        self._max_dedup_per_run = max(1, int(max_dedup_events_per_run))
        self._seen: dict[str, OrderedDict[tuple, None]] = {}
        self._dropped_duplicates = 0

        # Async forwarder helpers use a small per-bus loop-running flag so
        # publish() can be called safely from sync engine code while still
        # pushing into async subscriber queues created by the event loop.
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def dropped_duplicates(self) -> int:
        """Number of repeated events ignored by publish()."""
        with self._lock:
            return self._dropped_duplicates

    # -- publish --------------------------------------------------------

    def publish(self, event: ExecutionEvent) -> bool:
        """Publish an event to all current subscribers.

        Repeated publishes of the same event (same run, engine, sequence,
        kind, and data) are ignored. Returns True when delivered and False
        when dropped as a duplicate.
        """
        with self._lock:
            if self._dedup:
                seen = self._seen.setdefault(event.run_id, OrderedDict())
                signature = event_fingerprint(event)
                if signature in seen:
                    self._dropped_duplicates += 1
                    return False
                seen[signature] = None
                while len(seen) > self._max_dedup_per_run:
                    seen.popitem(last=False)
            # Track latest and monotonic sequence per run for diagnostics.
            self._sequence[event.run_id] = max(
                self._sequence.get(event.run_id, -1), event.sequence
            )
            self._latest[event.run_id] = event
            subs = list(self._subs)
            filtered = list(self._filtered)
            listeners = list(self._listeners.values())

        if self._loop is not None and self._loop.is_running():
            for queue in subs:
                try:
                    queue.put_nowait(event)
                except asyncio.QueueFull:
                    # Defensive: do not block producers on slow consumers yet.
                    pass

            for _filter, queue in filtered:
                try:
                    if _filter(event):
                        queue.put_nowait(event)
                except asyncio.QueueFull:
                    pass
        else:
            # Safety path for sync tests or unusual setups: still deliver to
            # any subscriber queues that can accept a synchronous put.
            for queue in subs:
                try:
                    queue.put_nowait(event)
                except asyncio.QueueFull:
                    pass
            for _filter, queue in filtered:
                try:
                    if _filter(event):
                        queue.put_nowait(event)
                except asyncio.QueueFull:
                    pass

        # Synchronous listeners run inside publish(), so consumers that need
        # guaranteed in-order delivery (for example the buffered scheduler)
        # do not depend on a queue or an async pump.
        for listener in listeners:
            try:
                listener(event)
            except Exception:  # noqa: BLE001
                logger.exception("execution bus listener failed")
        return True

    # -- synchronous listeners -------------------------------------------

    def add_listener(
        self, callback: Callable[[ExecutionEvent], None]
    ) -> int:
        """Register a callback that runs synchronously on every publish."""
        with self._lock:
            listener_id = self._next_listener_id
            self._next_listener_id += 1
            self._listeners[listener_id] = callback
            return listener_id

    def remove_listener(self, listener_id: int) -> bool:
        """Remove a synchronous listener. Returns True if it existed."""
        with self._lock:
            return self._listeners.pop(listener_id, None) is not None

    # -- subscribe -------------------------------------------------------

    def subscribe(self, capacity: int = 256) -> asyncio.Queue[ExecutionEvent]:
        """Subscribe to all events.

        Returns a queue consumers can ``async for`` or ``get`` from.
        """
        queue: asyncio.Queue[ExecutionEvent] = asyncio.Queue(maxsize=capacity)
        with self._lock:
            self._subs.append(queue)
            if self._loop is None:
                try:
                    self._loop = asyncio.get_running_loop()
                except RuntimeError:
                    pass
        return queue

    def subscribe_filtered(
        self, event_filter: EventFilter, capacity: int = 256
    ) -> asyncio.Queue[ExecutionEvent]:
        """Subscribe with a filter predicate."""
        queue: asyncio.Queue[ExecutionEvent] = asyncio.Queue(maxsize=capacity)
        with self._lock:
            self._filtered.append((event_filter, queue))
            if self._loop is None:
                try:
                    self._loop = asyncio.get_running_loop()
                except RuntimeError:
                    pass
        return queue

    def unsubscribe(self, queue: asyncio.Queue[ExecutionEvent]) -> None:
        with self._lock:
            if queue in self._subs:
                self._subs.remove(queue)
            self._filtered = [
                (f, q) for (f, q) in self._filtered if q is not queue
            ]

    async def subscribe_stream(
        self,
        run_id: str,
        engine_id: str,
        *,
        channel: str | None = None,
        capacity: int = 256,
    ) -> AsyncIterator[StreamChunk]:
        """Subscribe to stream chunks for one run/engine/channel.

        This is the intended hook for the live execution panel bridge.
        It wraps a filtered subscription queue so downstream consumers get
        only matching StreamChunk objects.
        """
        filtered = self.subscribe_filtered(
            lambda e: isinstance(e, StreamChunk)
            and e.run_id == run_id
            and e.engine_id == engine_id
            and (channel is None or e.data.get("channel") == channel),
            capacity=capacity,
        )

        try:
            while True:
                event = await filtered.get()
                if isinstance(event, StreamChunk):
                    yield event
                else:
                    yield typing_cast(StreamChunk, event)
        finally:
            self.unsubscribe(filtered)

    # -- diagnostics -----------------------------------------------------

    def latest_for_run(self, run_id: str) -> ExecutionEvent | None:
        return self._latest.get(run_id)

    def sequence_for_run(self, run_id: str) -> int:
        return self._sequence.get(run_id, 0)



# ---------------------------------------------------------------------------
# Dependency declarations
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EngineDependencies:
    """What an engine needs to run inside the execution subsystem.

    Engines declare these instead of reaching into the scheduler, bus, or
    persistence layer directly. The buffered scheduler satisfies them when
    it creates engine instances for a run.
    """

    # Shared event bus for emitting stream/status/log events.
    event_bus: ExecutionEventBus

    # Unique run identifier this engine instance should tag all events with.
    run_id: str

    # Engine id for this execution (matches RunRequest.engine_id).
    engine_id: str = ""

    # Optional database handle for persistence. May be None during a purely
    # live/demonstration run.
    db: Any = None

    # Optional program id for recon-source persistence.
    program_id: int | None = None

    # Target list this engine should run against.
    targets: list[str] = field(default_factory=list)

    # Execution metadata forwarded from the scheduler/context.
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SchedulerDependencies:
    """What the buffered scheduler needs from the platform.

    Declared separately so the scheduler can be tested without the full
    platform stack.
    """

    event_bus: ExecutionEventBus
    engine_registry: Any = None
    persistence: Any = None
    concurrency_limit: int = 1
    max_buffered_events_per_run: int = 4096
    per_engine_limits: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class RunRequest:
    """One request to execute a set of targets with one engine."""

    engine_id: str
    targets: list[str]
    run_id: str
    program_id: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Small convenience factories
# ---------------------------------------------------------------------------

def create_event_bus(*, dedup: bool = True,
                     max_dedup_events_per_run: int = 4096
                     ) -> ExecutionEventBus:
    """Create a fresh in-process execution event bus."""
    return ExecutionEventBus(
        dedup=dedup,
        max_dedup_events_per_run=max_dedup_events_per_run,
    )
