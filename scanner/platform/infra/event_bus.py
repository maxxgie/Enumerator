"""Event Bus and Communication Layer — centralized event-driven communication.

This module provides a thread-safe, asynchronous event bus that allows
different parts of Enumerator to communicate through events instead of
direct calls. Components publish events; interested subscribers receive
them independently.

Design principles
-----------------
- Event Bus is engine-agnostic: no reference to any scanner engine.
- Publishing is non-blocking: events are queued and dispatched asynchronously.
- Slow subscribers do not block publishers or other subscribers.
- Handler failures are captured and logged, never crash the bus.
- Thread-safe: all shared state protected by locks.
- No duplicate event delivery, no lost events.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set

logger = logging.getLogger("enumerator.infra.event_bus")

# ---------------------------------------------------------------------------
# Event types
# ---------------------------------------------------------------------------

class EventType(str, Enum):
    # Task events
    TASK_CREATED = "task.created"
    TASK_QUEUED = "task.queued"
    TASK_STARTED = "task.started"
    TASK_COMPLETED = "task.completed"
    TASK_FAILED = "task.failed"
    TASK_CANCELLED = "task.cancelled"
    TASK_TIMED_OUT = "task.timed_out"

    # Worker events
    WORKER_STARTED = "worker.started"
    WORKER_IDLE = "worker.idle"
    WORKER_BUSY = "worker.busy"
    WORKER_FAILED = "worker.failed"
    WORKER_STOPPED = "worker.stopped"

    # Result events
    RESULT_CREATED = "result.created"
    RESULT_UPDATED = "result.updated"
    RESULT_VALIDATED = "result.validated"

    # System events
    SYSTEM_STARTUP = "system.startup"
    SYSTEM_SHUTDOWN = "system.shutdown"
    CONFIG_CHANGED = "config.changed"
    ERROR_OCCURRED = "error.occurred"

    # Scheduler events
    SCHEDULER_STARTED = "scheduler.started"
    SCHEDULER_PAUSED = "scheduler.paused"
    SCHEDULER_RESUMED = "scheduler.resumed"
    SCHEDULER_STOPPED = "scheduler.stopped"

    # Generic / custom
    CUSTOM = "custom"


# ---------------------------------------------------------------------------
# Event model
# ---------------------------------------------------------------------------

@dataclass
class Event:
    """Generic event structure.

    Contains identity, source information, data, and processing status.
    """

    # -- Identity -----------------------------------------------------------

    event_id: str = field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:12]}")
    event_type: str = EventType.CUSTOM.value
    timestamp: float = field(default_factory=time.monotonic)

    # -- Source information -------------------------------------------------

    source_component: str = ""
    source_worker: Optional[str] = None
    source_task: Optional[str] = None

    # -- Data ---------------------------------------------------------------

    payload: Any = None
    metadata: dict = field(default_factory=dict)
    context: dict = field(default_factory=dict)

    # -- Status -------------------------------------------------------------

    processed: bool = False
    failed: bool = False
    retry_count: int = 0
    error: Optional[str] = None
    processing_time: float = 0.0

    def snapshot(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "source_component": self.source_component,
            "source_worker": self.source_worker,
            "source_task": self.source_task,
            "payload": self.payload,
            "metadata": dict(self.metadata),
            "context": dict(self.context),
            "processed": self.processed,
            "failed": self.failed,
            "retry_count": self.retry_count,
            "error": self.error,
            "processing_time": self.processing_time,
        }


# ---------------------------------------------------------------------------
# Event handler (subscriber callback)
# ---------------------------------------------------------------------------

@dataclass
class EventHandler:
    """Wraps a subscriber callback with metadata."""

    handler_id: str = field(default_factory=lambda: f"h-{uuid.uuid4().hex[:8]}")
    callback: Callable[[Event], None] = field(default=lambda e: None)
    component: str = ""
    event_types: Set[str] = field(default_factory=set)
    priority: int = 0  # higher = earlier execution
    active: bool = True


# ---------------------------------------------------------------------------
# Event Bus
# ---------------------------------------------------------------------------

class EventBus:
    """Centralized, thread-safe event bus.

    Publishers publish events; subscribers receive them asynchronously.
    Events are queued internally and dispatched by a background thread.
    Handlers execute in worker threads so a slow subscriber never blocks
    the dispatch loop or other subscribers.
    """

    def __init__(
        self,
        max_queue_size: int = 0,
        max_workers: int = 4,
        process_timeout: float = 30.0,
    ):
        self.max_queue_size = max(0, int(max_queue_size))  # 0 = unbounded
        self.max_workers = max(1, int(max_workers))
        self.process_timeout = max(0.1, float(process_timeout))

        # internal event queue
        self._queue: deque[Event] = deque()
        self._queue_lock = threading.Lock()
        self._queue_cond = threading.Condition(self._queue_lock)

        # subscriber registry: event_type -> list of EventHandler
        self._subscribers: Dict[str, List[EventHandler]] = defaultdict(list)
        self._subscriber_lock = threading.RLock()

        # dispatch state
        self._running = False
        self._stop_requested = False
        self._dispatch_thread: Optional[threading.Thread] = None
        self._worker_threads: List[threading.Thread] = []

        # handler execution queue + worker threads
        self._handler_queue: deque[tuple[EventHandler, Event]] = deque()
        self._handler_queue_lock = threading.Lock()
        self._handler_queue_cond = threading.Condition(
            self._handler_queue_lock
        )

        # statistics
        self._stats: Dict[str, Any] = {
            "events_published": 0,
            "events_processed": 0,
            "events_failed": 0,
            "events_dropped": 0,
            "subscribers_registered": 0,
            "handler_errors": 0,
        }
        self._stats_lock = threading.Lock()

        # event history (for debugging/monitoring)
        self._history: List[Event] = []
        self._history_lock = threading.Lock()
        self._max_history = 1000

        # start dispatch
        self.start()

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Start the event bus dispatch loop and worker threads."""
        if self._running:
            return
        self._running = True
        self._stop_requested = False
        # start dispatch thread
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop, daemon=True, name="event-bus-dispatch"
        )
        self._dispatch_thread.start()
        # start worker threads for handler execution
        for i in range(self.max_workers):
            t = threading.Thread(
                target=self._worker_loop, daemon=True, name=f"event-bus-worker-{i}"
            )
            t.start()
            self._worker_threads.append(t)
        logger.info("event bus started with %d workers", self.max_workers)

    def stop(self, wait: bool = True) -> None:
        """Stop the event bus."""
        self._stop_requested = True
        self._running = False
        with self._queue_cond:
            self._queue_cond.notify_all()
        with self._handler_queue_cond:
            self._handler_queue_cond.notify_all()
        if wait:
            if self._dispatch_thread is not None:
                self._dispatch_thread.join(timeout=5.0)
            for t in self._worker_threads:
                t.join(timeout=5.0)
        logger.info("event bus stopped")

    # -- publishing ----------------------------------------------------------

    def publish(
        self,
        event_type: str,
        payload: Any = None,
        source_component: str = "",
        source_worker: Optional[str] = None,
        source_task: Optional[str] = None,
        metadata: Optional[dict] = None,
        context: Optional[dict] = None,
    ) -> str:
        """Publish an event. Returns the event_id.

        Non-blocking: event is queued and dispatched asynchronously.
        """
        event = Event(
            event_type=event_type,
            payload=payload,
            source_component=source_component,
            source_worker=source_worker,
            source_task=source_task,
            metadata=metadata or {},
            context=context or {},
        )
        with self._queue_lock:
            if self.max_queue_size > 0 and len(self._queue) >= self.max_queue_size:
                # drop oldest event
                dropped = self._queue.popleft()
                with self._stats_lock:
                    self._stats["events_dropped"] += 1
                logger.warning("event queue full, dropped event %s", dropped.event_id)
            self._queue.append(event)
            self._queue_cond.notify()

        with self._stats_lock:
            self._stats["events_published"] += 1

        logger.debug("event published: %s (%s)", event.event_id, event_type)
        return event.event_id

    def publish_event(self, event: Event) -> str:
        """Publish a pre-constructed Event object."""
        with self._queue_lock:
            if self.max_queue_size > 0 and len(self._queue) >= self.max_queue_size:
                dropped = self._queue.popleft()
                with self._stats_lock:
                    self._stats["events_dropped"] += 1
                logger.warning("event queue full, dropped event %s", dropped.event_id)
            self._queue.append(event)
            self._queue_cond.notify()
        with self._stats_lock:
            self._stats["events_published"] += 1
        return event.event_id

    # -- subscribing ---------------------------------------------------------

    def subscribe(
        self,
        event_type: str,
        callback: Callable[[Event], None],
        component: str = "",
        priority: int = 0,
    ) -> str:
        """Subscribe to an event type. Returns handler_id."""
        handler = EventHandler(
            callback=callback,
            component=component,
            event_types={event_type},
            priority=priority,
        )
        with self._subscriber_lock:
            self._subscribers[event_type].append(handler)
            # sort by priority (higher first)
            self._subscribers[event_type].sort(key=lambda h: -h.priority)
            with self._stats_lock:
                self._stats["subscribers_registered"] += 1
        logger.info(
            "subscriber registered: %s for %s (component=%s)",
            handler.handler_id,
            event_type,
            component,
        )
        return handler.handler_id

    def subscribe_many(
        self,
        event_types: List[str],
        callback: Callable[[Event], None],
        component: str = "",
        priority: int = 0,
    ) -> List[str]:
        """Subscribe to multiple event types with the same callback."""
        ids = []
        for et in event_types:
            ids.append(self.subscribe(et, callback, component=component, priority=priority))
        return ids

    def subscribe_all(
        self,
        callback: Callable[[Event], None],
        component: str = "",
        priority: int = 0,
    ) -> str:
        """Subscribe to all event types (wildcard)."""
        handler = EventHandler(
            callback=callback,
            component=component,
            event_types=set(),  # empty = all
            priority=priority,
        )
        with self._subscriber_lock:
            # store under a special key
            self._subscribers["*"].append(handler)
            self._subscribers["*"].sort(key=lambda h: -h.priority)
            with self._stats_lock:
                self._stats["subscribers_registered"] += 1
        logger.info(
            "wildcard subscriber registered: %s (component=%s)",
            handler.handler_id,
            component,
        )
        return handler.handler_id

    def unsubscribe(self, handler_id: str) -> bool:
        """Unsubscribe a handler by id. Returns True if found and removed."""
        with self._subscriber_lock:
            for event_type, handlers in self._subscribers.items():
                for i, h in enumerate(handlers):
                    if h.handler_id == handler_id:
                        handlers.pop(i)
                        with self._stats_lock:
                            self._stats["subscribers_registered"] = max(
                                0, self._stats["subscribers_registered"] - 1
                            )
                        logger.info("subscriber unregistered: %s", handler_id)
                        return True
        return False

    def unsubscribe_component(self, component: str) -> int:
        """Unsubscribe all handlers for a component. Returns count removed."""
        removed = 0
        with self._subscriber_lock:
            for event_type, handlers in self._subscribers.items():
                to_remove = [h for h in handlers if h.component == component]
                for h in to_remove:
                    handlers.remove(h)
                    removed += 1
        with self._stats_lock:
            self._stats["subscribers_registered"] = max(
                0, self._stats["subscribers_registered"] - removed
            )
        if removed > 0:
            logger.info("unregistered %d handlers for component %s", removed, component)
        return removed

    # -- dispatch ------------------------------------------------------------

    def _dispatch_loop(self) -> None:
        """Main dispatch loop: pulls events from queue and dispatches to workers."""
        while not self._stop_requested:
            event = None
            with self._queue_cond:
                while not self._queue and not self._stop_requested:
                    self._queue_cond.wait(timeout=0.1)
                if self._stop_requested:
                    break
                if self._queue:
                    event = self._queue.popleft()
            if event is not None:
                # dispatch to worker pool (non-blocking)
                self._dispatch_event(event)

    def _dispatch_event(self, event: Event) -> None:
        """Dispatch an event to all matching subscribers.

        Submits handler execution to the worker thread pool so that
        a slow subscriber never blocks the dispatch loop or other
        subscribers.
        """
        # get matching handlers
        handlers = self._get_handlers(event.event_type)
        if not handlers:
            # no subscribers; mark as processed
            event.processed = True
            self._record_history(event)
            with self._stats_lock:
                self._stats["events_processed"] += 1
            return

        # submit each handler to the worker thread pool
        for handler in handlers:
            if not handler.active:
                continue
            # submit execution to worker queue (non-blocking)
            with self._handler_queue_lock:
                self._handler_queue.append((handler, event))
                self._handler_queue_cond.notify()

    def _get_handlers(self, event_type: str) -> List[EventHandler]:
        """Get all handlers matching an event type."""
        with self._subscriber_lock:
            handlers = []
            # specific type handlers
            handlers.extend(self._subscribers.get(event_type, []))
            # wildcard handlers
            handlers.extend(self._subscribers.get("*", []))
            # sort by priority (higher first)
            handlers.sort(key=lambda h: -h.priority)
            return handlers

    def _execute_handler(self, handler: EventHandler, event: Event) -> None:
        """Execute a single handler, capturing errors.

        This method is called by worker threads.
        """
        start = time.monotonic()
        try:
            handler.callback(event)
            event.processed = True
            with self._stats_lock:
                self._stats["events_processed"] += 1
        except Exception as exc:  # noqa: BLE001
            event.failed = True
            event.error = f"{type(exc).__name__}: {exc}"
            with self._stats_lock:
                self._stats["events_failed"] += 1
                self._stats["handler_errors"] += 1
            logger.error(
                "handler %s failed for event %s: %s",
                handler.handler_id,
                event.event_id,
                exc,
                exc_info=True,
            )
        finally:
            elapsed = time.monotonic() - start
            event.processing_time = elapsed
            self._record_history(event)

    def _worker_loop(self) -> None:
        """Worker thread loop for handler execution.

        Pulls handler-event pairs from the handler queue and executes
        them, one at a time, so that slow handlers do not block other
        handlers or the dispatch loop.
        """
        while not self._stop_requested:
            handler_event_pair = None
            with self._handler_queue_cond:
                while (
                    not self._handler_queue
                    and not self._stop_requested
                ):
                    self._handler_queue_cond.wait(timeout=0.1)
                if self._stop_requested:
                    break
                if self._handler_queue:
                    handler_event_pair = self._handler_queue.popleft()
            if handler_event_pair is not None:
                handler, event = handler_event_pair
                self._execute_handler(handler, event)

    # -- history -------------------------------------------------------------

    def _record_history(self, event: Event) -> None:
        """Record event in history."""
        with self._history_lock:
            self._history.append(event)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history :]

    # -- queries -------------------------------------------------------------

    def get_history(self, event_type: Optional[str] = None, limit: int = 100) -> List[dict]:
        """Get event history, optionally filtered by type."""
        with self._history_lock:
            events = list(self._history)
        if event_type is not None:
            events = [e for e in events if e.event_type == event_type]
        return [e.snapshot() for e in events[-limit:]]

    def get_stats(self) -> dict[str, Any]:
        """Get event bus statistics."""
        with self._stats_lock:
            stats = dict(self._stats)
        with self._queue_lock:
            stats["queue_size"] = len(self._queue)
        with self._subscriber_lock:
            total_subs = sum(len(hs) for hs in self._subscribers.values())
            stats["total_subscribers"] = total_subs
        stats["running"] = self._running
        stats["stop_requested"] = self._stop_requested
        return stats

    def subscriber_count(self, event_type: Optional[str] = None) -> int:
        """Get number of subscribers for an event type (or total)."""
        with self._subscriber_lock:
            if event_type is None:
                return sum(len(hs) for hs in self._subscribers.values())
            return len(self._subscribers.get(event_type, []))

    def clear_history(self) -> None:
        """Clear event history."""
        with self._history_lock:
            self._history.clear()

    # -- context manager -----------------------------------------------------

    def __enter__(self) -> "EventBus":
        return self

    def __exit__(self, *exc) -> None:
        self.stop(wait=True)


# ---------------------------------------------------------------------------
# Convenience publisher (module-level)
# ---------------------------------------------------------------------------

_default_bus: Optional[EventBus] = None
_default_lock = threading.Lock()


def get_default_bus() -> EventBus:
    """Get or create the default global event bus."""
    global _default_bus
    with _default_lock:
        if _default_bus is None:
            _default_bus = EventBus()
        return _default_bus


def set_default_bus(bus: EventBus) -> None:
    """Set the default global event bus."""
    global _default_bus
    with _default_lock:
        _default_bus = bus


def publish(
    event_type: str,
    payload: Any = None,
    source_component: str = "",
    source_worker: Optional[str] = None,
    source_task: Optional[str] = None,
    metadata: Optional[dict] = None,
    context: Optional[dict] = None,
) -> str:
    """Publish an event to the default bus."""
    return get_default_bus().publish(
        event_type=event_type,
        payload=payload,
        source_component=source_component,
        source_worker=source_worker,
        source_task=source_task,
        metadata=metadata,
        context=context,
    )


def subscribe(
    event_type: str,
    callback: Callable[[Event], None],
    component: str = "",
    priority: int = 0,
) -> str:
    """Subscribe to an event type on the default bus."""
    return get_default_bus().subscribe(
        event_type=event_type,
        callback=callback,
        component=component,
        priority=priority,
    )


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_event_bus(
    max_queue_size: int = 0,
    max_workers: int = 4,
    process_timeout: float = 30.0,
) -> EventBus:
    return EventBus(
        max_queue_size=max_queue_size,
        max_workers=max_workers,
        process_timeout=process_timeout,
    )


# ---------------------------------------------------------------------------
# Export __all__
# ---------------------------------------------------------------------------

__all__ = [
    "EventBus",
    "Event",
    "EventType",
    "EventHandler",
    "create_event_bus",
    "get_default_bus",
    "set_default_bus",
    "publish",
    "subscribe",
]