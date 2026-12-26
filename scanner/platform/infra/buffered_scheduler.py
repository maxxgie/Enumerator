"""Buffered scheduler — extends the execution event bus.

This is the second slice of the execution refactor.

Scope:
- queue run requests and execute them with a small concurrency limit
- honour engine dependency declarations (RunRequest.depends_on)
- buffer every unique bus event per run in sequence order (duplicates dropped)
- let consumers poll buffered events incrementally (since_sequence)
- emit a final RunStatus on completion or failure

Not in this slice:
- database persistence model
- crash recovery, GUI dashboard redesign
"""

from __future__ import annotations
import time

import asyncio
import contextlib
import inspect
import logging
import threading
from collections import OrderedDict, deque
from dataclasses import dataclass, field, replace
from typing import Any, Awaitable, Callable, Iterable

from .execution_bus import (
    EngineDependencies,
    ExecutionEvent,
    ExecutionEventBus,
    RunRequest,
    event_fingerprint,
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
    result: Any = None


class BufferedEventBuffer:
    """Thread-safe per-run event buffer with its own sequence counter.

    The buffer ignores the sequence number on incoming events. It assigns
    one monotonic sequence per run, in append order, under a lock. Lifecycle
    events and engine-emitted events share this single counter, so their
    sequence numbers cannot collide.
    """

    def __init__(self, max_events_per_run: int = 4096,
                 event_sink: Callable[[ExecutionEvent], None] | None = None
                 ) -> None:
        self.max_events_per_run = max(1, int(max_events_per_run))
        self._event_sink = event_sink
        self._lock = threading.Lock()
        self._events: dict[str, list[ExecutionEvent]] = {}
        self._next_sequence: dict[str, int] = {}
        self._seen: dict[str, OrderedDict[tuple, None]] = {}
        self._canonical: dict[str, OrderedDict[tuple, ExecutionEvent]] = {}
        self._dropped: dict[str, int] = {}
        self._evictions: int = 0
        self._max_seen = max(4096, self.max_events_per_run)

    def append(self, event: ExecutionEvent) -> ExecutionEvent | None:
        """Append an event and return its buffered copy with canonical sequence.

        Repeated copies of the same event are ignored and return None.
        """
        with self._lock:
            seen = self._seen.setdefault(event.run_id, OrderedDict())
            signature = event_fingerprint(event)
            if signature in seen:
                self._dropped[event.run_id] = self._dropped.get(
                    event.run_id, 0) + 1
                return None
            seen[signature] = None
            while len(seen) > self._max_seen:
                seen.popitem(last=False)
            sequence = self._next_sequence.get(event.run_id, 0)
            self._next_sequence[event.run_id] = sequence + 1
            canonical = replace(event, sequence=sequence)
            canonical_map = self._canonical.setdefault(
                event.run_id, OrderedDict())
            canonical_map[signature] = canonical
            while len(canonical_map) > self._max_seen:
                canonical_map.popitem(last=False)
            events = self._events.setdefault(event.run_id, [])
            events.append(canonical)
            if len(events) > self.max_events_per_run:
                evicted = len(events) - self.max_events_per_run
                del events[: evicted]
                self._evictions += evicted
            sink = self._event_sink
        if sink is not None:
            try:
                sink(canonical)
            except Exception:  # noqa: BLE001
                logger.exception("execution event persistence failed for %s",
                                 event.run_id)
        return canonical

    def canonical_for(self, event: ExecutionEvent) -> ExecutionEvent | None:
        """Return the buffered canonical copy for a raw published event."""
        with self._lock:
            canonical = self._canonical.get(event.run_id)
            if canonical is None:
                return None
            return canonical.get(event_fingerprint(event))

    def dropped(self, run_id: str) -> int:
        """Number of duplicate events ignored for a run."""
        with self._lock:
            return self._dropped.get(run_id, 0)

    def evictions(self) -> int:
        """Total number of buffered events evicted due to per-run cap."""
        with self._lock:
            return self._evictions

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


@dataclass
class _Waiter:
    loop: asyncio.AbstractEventLoop
    event: asyncio.Event
    granted: bool = False


class BufferedScheduler:
    """Run engines through the event bus with buffered, ordered output.

    The scheduler registers a synchronous listener on the bus. Every event
    published while it runs is copied directly into
    :class:`BufferedEventBuffer` keyed by ``run_id`` inside ``publish()``, so
    consumers can read live output incrementally via :meth:`poll` with no
    async pump or drain loop.

    Runs wait in a fair per-engine queue when the global concurrency limit or
    an engine's ``per_engine_limits`` entry is full. Queued runs do not emit
    events until they are admitted.
    """

    def __init__(
        self,
        deps: SchedulerDependencies | None = None,
        *,
        buffer: BufferedEventBuffer | None = None,
    ) -> None:
        self.deps = deps or SchedulerDependencies(event_bus=ExecutionEventBus())
        self.bus: ExecutionEventBus = self.deps.event_bus
        if buffer is None:
            persistence = self.deps.persistence
            sink = getattr(persistence, "save_execution_event", None)
            buffer = BufferedEventBuffer(
                max_events_per_run=self.deps.max_buffered_events_per_run,
                event_sink=sink if callable(sink) else None,
            )
        self.buffer = buffer
        self._handlers: dict[str, EngineHandler] = {}
        self._runs: dict[str, RunState] = {}
        self._deps_runs: dict[str, set[str]] = {}
        self._lock = threading.Lock()
        self._started = False
        self._listener_id: int | None = None

        # Admission control for per-engine and global run concurrency.
        base_limit = max(1, int(self.deps.concurrency_limit or 1))
        self._per_engine_limits = {
            str(k): max(1, int(v))
            for k, v in (self.deps.per_engine_limits or {}).items()
        }
        # Explicit per-engine limits can raise the overall ceiling; old
        # callers with only concurrency_limit keep the same global cap.
        self._global_limit = max(
            base_limit,
            max(self._per_engine_limits.values(), default=0),
        )
        self._admit_lock = threading.Lock()
        self._active_total = 0
        self._active_by_engine: dict[str, int] = {}
        self._waiters: dict[str, deque[_Waiter]] = {}
        self._engine_ring: deque[str] = deque()
        # Metrics
        self._queue_wait_total: float = 0.0
        self._queue_wait_count: int = 0
        self._queue_wait_recent: deque[float] = deque(maxlen=1000)

    # -- admission control --------------------------------------------------

    def _engine_limit(self, engine_id: str) -> int:
        return self._per_engine_limits.get(engine_id, self._global_limit)

    def _can_admit_locked(self, engine_id: str) -> bool:
        if self._active_total >= self._global_limit:
            return False
        return self._active_by_engine.get(engine_id, 0) < self._engine_limit(
            engine_id)

    def _reserve_locked(self, engine_id: str) -> None:
        self._active_total += 1
        self._active_by_engine[engine_id] = (
            self._active_by_engine.get(engine_id, 0) + 1)

    def _release_locked(self, engine_id: str) -> None:
        self._active_total = max(0, self._active_total - 1)
        count = self._active_by_engine.get(engine_id, 0) - 1
        if count <= 0:
            self._active_by_engine.pop(engine_id, None)
        else:
            self._active_by_engine[engine_id] = count

    def _dispatch_locked(self) -> None:
        while self._active_total < self._global_limit and self._engine_ring:
            picked: tuple[str, _Waiter] | None = None
            for _ in range(len(self._engine_ring)):
                engine_id = self._engine_ring[0]
                bucket = self._waiters.get(engine_id)
                if not bucket:
                    self._engine_ring.popleft()
                    self._waiters.pop(engine_id, None)
                    continue
                # Round-robin: rotate to the back before checking capacity.
                self._engine_ring.rotate(-1)
                if not self._can_admit_locked(engine_id):
                    continue
                waiter = bucket.popleft()
                if not bucket:
                    self._waiters.pop(engine_id, None)
                    with contextlib.suppress(ValueError):
                        self._engine_ring.remove(engine_id)
                picked = (engine_id, waiter)
                break
            if picked is None:
                break
            engine_id, waiter = picked
            waiter.granted = True
            self._reserve_locked(engine_id)
            try:
                waiter.loop.call_soon_threadsafe(waiter.event.set)
            except RuntimeError:
                # Waiting loop closed before its wakeup ran.
                waiter.granted = False
                self._release_locked(engine_id)
                continue

    async def _acquire(self, engine_id: str) -> None:
        start_ts = time.monotonic()
        with self._admit_lock:
            if self._can_admit_locked(engine_id):
                self._reserve_locked(engine_id)
                elapsed = time.monotonic() - start_ts
                self._queue_wait_total += elapsed
                self._queue_wait_count += 1
                self._queue_wait_recent.append(elapsed)
                return
            waiter = _Waiter(
                loop=asyncio.get_running_loop(),
                event=asyncio.Event(),
            )
            bucket = self._waiters.setdefault(engine_id, deque())
            if not bucket:
                self._engine_ring.append(engine_id)
            bucket.append(waiter)
        try:
            await waiter.event.wait()
            if waiter.granted:
                elapsed = time.monotonic() - start_ts
                with self._admit_lock:
                    self._queue_wait_total += elapsed
                    self._queue_wait_count += 1
                    self._queue_wait_recent.append(elapsed)
        except BaseException:
            with self._admit_lock:
                if waiter.granted:
                    waiter.granted = False
                    self._release_locked(engine_id)
                    self._dispatch_locked()
                else:
                    bucket = self._waiters.get(engine_id)
                    if bucket is not None and waiter in bucket:
                        bucket.remove(waiter)
                        if not bucket:
                            self._waiters.pop(engine_id, None)
                            with contextlib.suppress(ValueError):
                                self._engine_ring.remove(engine_id)
            raise

    def _release(self, engine_id: str) -> None:
        with self._admit_lock:
            self._release_locked(engine_id)
            # Give other engines a turn first, then same-engine waiters.
            if engine_id in self._engine_ring:
                with contextlib.suppress(ValueError):
                    self._engine_ring.remove(engine_id)
                if self._waiters.get(engine_id):
                    self._engine_ring.append(engine_id)
            self._dispatch_locked()

    def update_limits(self, concurrency_limit: int | None = None,
                      per_engine_limits: dict[str, int] | None = None) -> None:
        """Update concurrency limits at runtime."""
        with self._admit_lock:
            if concurrency_limit is not None:
                self.deps = replace(self.deps, concurrency_limit=concurrency_limit)
            if per_engine_limits is not None:
                self.deps = replace(self.deps, per_engine_limits=dict(per_engine_limits))
            base_limit = max(1, int(self.deps.concurrency_limit or 1))
            self._per_engine_limits = {
                str(k): max(1, int(v))
                for k, v in (self.deps.per_engine_limits or {}).items()
            }
            self._global_limit = max(
                base_limit,
                max(self._per_engine_limits.values(), default=0),
            )

    def metrics(self) -> dict:
        """Return observable metrics: queue wait time, active runs, queue depth, duplicates dropped."""
        with self._admit_lock:
            avg_wait = (self._queue_wait_total / self._queue_wait_count
                        if self._queue_wait_count else 0.0)
            queue_depth = sum(len(b) for b in self._waiters.values())
            active_runs = self._active_total
        dup_dropped = 0
        try:
            with self.buffer._lock:
                dup_dropped = sum(self.buffer._dropped.values())
        except Exception:
            pass
        return {
            "avg_queue_wait_seconds": avg_wait,
            "queue_wait_samples": self._queue_wait_count,
            "active_runs": active_runs,
            "queue_depth": queue_depth,
            "duplicates_dropped": dup_dropped,
        }

    def queued_count(self, engine_id: str | None = None) -> int:
        """Number of runs waiting for admission (all or one engine)."""
        with self._admit_lock:
            if engine_id is not None:
                return len(self._waiters.get(engine_id, ()))
            return sum(len(bucket) for bucket in self._waiters.values())

    def active_count(self, engine_id: str | None = None) -> int:
        """Number of admitted running executions (all or one engine)."""
        with self._admit_lock:
            if engine_id is not None:
                return self._active_by_engine.get(engine_id, 0)
            return self._active_total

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
        """Register the buffer listener and start buffering published events."""
        if self._started:
            return
        self._listener_id = self.bus.add_listener(self.buffer.append)
        self._started = True

    async def stop(self) -> None:
        """Stop buffering events."""
        if not self._started:
            return
        self._started = False
        if self._listener_id is not None:
            self.bus.remove_listener(self._listener_id)
            self._listener_id = None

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
        state = RunState(request=request, status="queued")
        self._runs[request.run_id] = state
        try:
            await self._acquire(request.engine_id)
        except BaseException:
            state.status = "cancelled"
            raise

        try:
            state.status = "running"
            deps = EngineDependencies(
                event_bus=self.bus,
                run_id=request.run_id,
                engine_id=request.engine_id,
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
                    items = []
                    async for item in result:
                        items.append(item)
                    state.result = items
                elif inspect.isawaitable(result):
                    state.result = await result
                else:
                    state.result = result
            except Exception as exc:  # noqa: BLE001
                state.status = "failed"
                state.error = str(exc)
                logger.exception("buffered run %s failed: %s",
                                 request.run_id, exc)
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
        finally:
            self._release(request.engine_id)

        return state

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

        states: dict[str, RunState] = {}

        async def _one(req: RunRequest) -> None:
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
