"""Buffered scheduler — extends the execution event bus.

This is the second slice of the execution refactor.

Scope:
- queue run requests and execute them with a small concurrency limit
- honour engine dependency declarations (RunRequest.depends_on)
- buffer every bus event per run in sequence order
- let consumers poll buffered events incrementally (since_sequence)
- emit a final RunStatus on completion or failure

Not in this slice:
- database persistence model
- crash recovery, deduplication, GUI dashboard redesign
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Iterable

from .execution_bus import (
    EngineDependencies,
    ExecutionEvent,
    ExecutionEventBus,
    RunRequest,
    RunStatus,
    SchedulerDependencies,
    StreamChunk,
)

logger = logging.getLogger("enumerator.infra.buffered_scheduler")

EngineHandler = Callable[[EngineDependencies], Awaitable[Any]]
"""Engine handler. May return a value or an async iterator of items."""


@dataclass
class RunState:
    """Tracked state of one submitted run."""

    request: RunRequest
    status: str = "queued"  # queued | running | completed | failed
    events: list[ExecutionEvent] = field(default_factory=list)
    error: str | None = None


class BufferedEventBuffer:
    """Thread-safe per-run event buffer with its own sequence counter.

    The buffer ignores the sequence number on incoming events. It assigns
    one monotonic sequence per run, in append order, under a lock. Lifecycle
    events and engine-emitted events share this single counter, so their
    sequence numbers cannot collide.
    """

    def __init__(self, max_events_per_run: int = 4096) -> None:
        self.max_events_per_run = max(1, int(max_events_per_run))
        self._lock = threading.Lock()
        self._events: dict[str, list[ExecutionEvent]] = {}
        self._next_sequence: dict[str, int] = {}

    def append(self, event: ExecutionEvent) -> ExecutionEvent:
        """Append an event and return its buffered copy with canonical sequence."""
        with self._lock:
            sequence = self._next_sequence.get(event.run_id, 0)
            self._next_sequence[event.run_id] = sequence + 1
            canonical = replace(event, sequence=sequence)
            events = self._events.setdefault(event.run_id, [])
            events.append(canonical)
            if len(events) > self.max_events_per_run:
                del events[: len(events) - self.max_events_per_run]
            return canonical

    def poll(self, run_id: str, since_sequence: int = -1) -> list[ExecutionEvent]:
        """Return buffered events for a run with sequence > since_sequence."""
        with self._lock:
            events = list(self._events.get(run_id, []))
        picked = [e for e in events if e.sequence > since_sequence]
        picked.sort(key=lambda e: e.sequence)
        return picked

    def count(self, run_id: str) -> int:
        with self._lock:
            return len(self._events.get(run_id, []))


class BufferedScheduler:
    """Run engines through the event bus with buffered, ordered output.

    The scheduler subscribes to the bus once. Every event published while it
    runs is copied into :class:`BufferedEventBuffer` keyed by ``run_id`` so
    consumers can read live output incrementally via :meth:`poll`.
    """

    def __init__(
        self,
        deps: SchedulerDependencies | None = None,
        *,
        buffer: BufferedEventBuffer | None = None,
    ) -> None:
        self.deps = deps or SchedulerDependencies(event_bus=ExecutionEventBus())
        self.bus: ExecutionEventBus = self.deps.event_bus
        self.buffer = buffer or BufferedEventBuffer(
            max_events_per_run=self.deps.max_buffered_events_per_run
        )
        self._handlers: dict[str, EngineHandler] = {}
        self._runs: dict[str, RunState] = {}
        self._deps_runs: dict[str, set[str]] = {}
        self._lock = threading.Lock()
        self._started = False
        self._bus_queue: asyncio.Queue[ExecutionEvent] | None = None
        self._pump_task: asyncio.Task[None] | None = None

    # -- registration -------------------------------------------------------

    def register(self, engine_id: str, handler: EngineHandler) -> None:
        """Register an engine handler by engine id."""
        self._handlers[engine_id] = handler

    def register_engine(
        self,
        engine_id: str,
        engine: Any,
        *,
        start_engine: bool = False,
        stop_engine: bool = False,
    ) -> None:
        """Connect a real streaming engine that implements execute_stream."""
        from .engine_stream_bridge import make_engine_handler

        self.register(
            engine_id,
            make_engine_handler(
                engine, start_engine=start_engine, stop_engine=stop_engine
            ),
        )

    def has_handler(self, engine_id: str) -> bool:
        return engine_id in self._handlers

    # -- lifecycle ----------------------------------------------------------

    async def start(self) -> None:
        """Subscribe to the bus and start buffering published events."""
        if self._started:
            return
        self._bus_queue = self.bus.subscribe(capacity=1024)
        self._pump_task = asyncio.create_task(self._pump())
        self._started = True

    async def stop(self) -> None:
        """Stop buffering events."""
        if not self._started:
            return
        self._started = False
        if self._pump_task is not None:
            self._pump_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._pump_task
            self._pump_task = None
        if self._bus_queue is not None:
            self.bus.unsubscribe(self._bus_queue)
            self._bus_queue = None

    async def _pump(self) -> None:
        queue = self._bus_queue
        if queue is None:
            return
        try:
            while True:
                event = await queue.get()
                self.buffer.append(event)
        except asyncio.CancelledError:
            return

    # -- polling ------------------------------------------------------------

    def poll(self, run_id: str, since_sequence: int = -1) -> list[ExecutionEvent]:
        """Return newer buffered events for a run, ordered by sequence."""
        return self.buffer.poll(run_id, since_sequence=since_sequence)

    def status(self, run_id: str) -> str | None:
        state = self._runs.get(run_id)
        return state.status if state else None

    def runs(self) -> list[str]:
        return list(self._runs)

    # -- submission ---------------------------------------------------------

    async def run(self, request: RunRequest) -> RunState:
        """Execute one run request and return its final state."""
        await self.start()
        handler = self._handlers.get(request.engine_id)
        if handler is None:
            raise ValueError(
                f"no handler registered for engine {request.engine_id!r}"
            )
        state = RunState(request=request, status="running")
        self._runs[request.run_id] = state

        deps = EngineDependencies(
            event_bus=self.bus,
            run_id=request.run_id,
            program_id=request.program_id,
            targets=list(request.targets),
            metadata=dict(request.metadata),
        )

        # The buffer assigns canonical sequence numbers in arrival order.
        # The placeholder sequence here is never used by buffered consumers.
        self.bus.publish(
            RunStatus(
                run_id=request.run_id,
                engine_id=request.engine_id,
                sequence=0,
                data={"lifecycle": "started", "status": "running"},
            )
        )

        try:
            result = handler(deps)
            if hasattr(result, "__aiter__"):
                async for _item in result:
                    pass
            elif asyncio.iscoroutine(result):
                await result
        except Exception as exc:  # noqa: BLE001
            state.status = "failed"
            state.error = str(exc)
            logger.exception("buffered run %s failed: %s", request.run_id, exc)
            # Drain engine events first, so the final status is appended
            # after every buffered event.
            await self._drain_pump()
            self.bus.publish(
                RunStatus(
                    run_id=request.run_id,
                    engine_id=request.engine_id,
                    sequence=0,
                    data={
                        "lifecycle": "failed",
                        "final": True,
                        "error": str(exc),
                    },
                )
            )
        else:
            state.status = "completed"
            # Drain engine events first, so the final status is appended
            # after every buffered event and gets the highest sequence.
            await self._drain_pump()
            self.bus.publish(
                RunStatus(
                    run_id=request.run_id,
                    engine_id=request.engine_id,
                    sequence=0,
                    data={
                        "lifecycle": "completed",
                        "final": True,
                        "targets_scanned": len(request.targets),
                    },
                )
            )

        # Let the pump capture the final status event too.
        await self._drain_pump()
        return state

    async def _drain_pump(self) -> None:
        """Wait until the pump has copied all queued events to the buffer."""
        q = self._bus_queue
        for _ in range(1000):
            await asyncio.sleep(0)
            if q is None or q.empty():
                await asyncio.sleep(0)
                if q is None or q.empty():
                    return

    async def run_many(
        self,
        requests: Iterable[RunRequest],
        dependencies: dict[str, Iterable[str]] | None = None,
    ) -> dict[str, RunState]:
        """Run requests with a concurrency limit and run-id dependencies.

        ``dependencies`` maps run_id -> list of run_ids that must complete
        before that run starts.
        """
        await self.start()
        req_list = list(requests)
        dep_map = {
            rid: set(ids or ())
            for rid, ids in (dependencies or {}).items()
        }
        for req in req_list:
            if req.depends_on:
                dep_map.setdefault(req.run_id, set()).update(req.depends_on)
        known = {r.run_id for r in req_list}
        for rid, ids in dep_map.items():
            for dep in ids:
                if dep not in known:
                    raise ValueError(
                        f"run {rid!r} depends on unknown run id {dep!r}"
                    )

        limit = max(1, int(self.deps.concurrency_limit or 1))
        sem = asyncio.Semaphore(limit)
        states: dict[str, RunState] = {}

        async def _one(req: RunRequest) -> None:
            async with sem:
                states[req.run_id] = await self.run(req)

        pending = {r.run_id: r for r in req_list}
        while pending:
            ready = [
                rid
                for rid in pending
                if not (dep_map.get(rid, set()) & set(pending))
            ]
            if not ready:
                raise ValueError("cyclic run dependencies detected")
            await asyncio.gather(*(_one(pending.pop(rid)) for rid in ready))
        return states


def create_buffered_scheduler(
    deps: SchedulerDependencies | None = None,
    **kwargs: Any,
) -> BufferedScheduler:
    """Create a fresh buffered scheduler."""
    return BufferedScheduler(deps=deps, **kwargs)


__all__ = [
    "BufferedEventBuffer",
    "BufferedScheduler",
    "RunState",
    "create_buffered_scheduler",
]
