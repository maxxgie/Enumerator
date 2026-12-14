"""Domain events for port discovery (Phase 20 contract).

Lightweight in-process pub/sub. ``NetworkScanner`` emits events for
significant milestones; intelligence ingestion, reasoning, workflow
branching, and GUI progress consumers subscribe instead of polling.

Kinds emitted by the scanner:

- ``host_discovered`` — host resolved and allowed through scope/egress
- ``port_discovered`` — open port found
- ``port_state_changed`` — non-open state recorded (closed/filtered)
- ``service_identified`` — service classified for an open port
- ``technology_detected`` — service implies a technology fingerprint
- ``certificate_discovered`` — TLS peer certificate observed
- ``discovery_completed`` — per-asset scan finished (summary counts)

Handlers receive one ``NetworkEvent`` and must not raise; exceptions are
captured in ``bus.errors`` so a faulty subscriber never breaks scanning.
"""

from __future__ import annotations

import threading
import weakref
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

HOST_DISCOVERED = "host_discovered"
PORT_DISCOVERED = "port_discovered"
PORT_STATE_CHANGED = "port_state_changed"
SERVICE_IDENTIFIED = "service_identified"
TECHNOLOGY_DETECTED = "technology_detected"
CERTIFICATE_DISCOVERED = "certificate_discovered"
DISCOVERY_COMPLETED = "discovery_completed"
WILDCARD = "*"


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class NetworkEvent:
    kind: str
    program_id: int
    asset: str
    data: dict = field(default_factory=dict)
    created_at: str = field(default_factory=_now)


Handler = Callable[[NetworkEvent], None]


@dataclass
class NetworkEventBus:
    _handlers: dict[str, list[Handler]] = field(default_factory=dict)
    _lock: threading.RLock = field(default_factory=threading.RLock)
    errors: list[tuple[str, str]] = field(default_factory=list)
    _history_size: int = 1000
    _history: deque = field(default_factory=deque, repr=False, compare=False)
    # (id(db), key) -> TimelineSink, pruned automatically when the db dies.
    _sinks: dict = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._history = deque(self._history,
                              maxlen=max(0, int(self._history_size or 0)))

    def subscribe(self, kind: str, handler: Handler) -> Handler:
        with self._lock:
            self._handlers.setdefault(kind, []).append(handler)
        return handler

    def unsubscribe(self, kind: str, handler: Handler) -> bool:
        """Remove one handler registration; True if it was subscribed."""
        with self._lock:
            handlers = self._handlers.get(kind)
            if not handlers:
                return False
            try:
                handlers.remove(handler)
            except ValueError:
                return False
            return True

    def emit(self, event: NetworkEvent) -> int:
        snapshot = NetworkEvent(
            kind=event.kind, program_id=event.program_id, asset=event.asset,
            data=dict(event.data or {}), created_at=event.created_at)
        with self._lock:
            self._history.append(snapshot)
            handlers = (list(self._handlers.get(event.kind, []))
                        + list(self._handlers.get(WILDCARD, [])))
        delivered = 0
        for handler in handlers:
            try:
                handler(event)
            except Exception as exc:  # subscriber isolation
                with self._lock:
                    self.errors.append((event.kind, repr(exc)))
            else:
                delivered += 1
        return delivered

    def recent(self, kind: str | None = None, limit: int = 100) -> list[NetworkEvent]:
        """Bounded in-process history, newest first (survives subscriber churn)."""
        with self._lock:
            rows = list(self._history)
        if kind:
            rows = [e for e in rows if e.kind == kind]
        rows.reverse()
        return rows[:max(0, int(limit or 0))]


# Event kinds the scanner does not already persist as timeline rows.
PERSISTED_KINDS = (
    HOST_DISCOVERED, SERVICE_IDENTIFIED, TECHNOLOGY_DETECTED,
    CERTIFICATE_DISCOVERED, DISCOVERY_COMPLETED,
)


class TimelineSink:
    """Persistent sink: writes bus events to the network timeline table.

    Only kinds the scanner does not already record itself are written,
    so attaching the sink never duplicates existing timeline rows.

    The database is held through a weak reference: a sink subscribed to a
    long-lived bus (notably ``DEFAULT_BUS``) must neither keep a discarded
    database alive nor write into it after its owner dropped it. When the
    database dies the sink becomes inert and ``attach_timeline_sink``'s
    weakref callback prunes it from the bus.
    """

    def __init__(self, db, source: str = "network") -> None:
        self._source = source
        self._bus: NetworkEventBus | None = None
        self._key: object = None
        self._db_ref = weakref.ref(db) if db is not None else None

    @property
    def db(self):
        """The live database, or None once its owner has dropped it."""
        return self._db_ref() if self._db_ref is not None else None

    def detach(self) -> bool:
        """Unsubscribe from the owning bus; True if it was attached."""
        bus, self._bus = self._bus, None
        if bus is None:
            return False
        removed = False
        for kind in PERSISTED_KINDS:
            removed = bus.unsubscribe(kind, self) or removed
        return removed

    def __call__(self, event: NetworkEvent) -> None:
        db = self.db
        if db is None or event.kind not in PERSISTED_KINDS:
            return
        d = event.data or {}
        if event.kind == HOST_DISCOVERED:
            detail = str(d.get("ip") or "")
        elif event.kind == SERVICE_IDENTIFIED:
            detail = (f"{d.get('ip', '')}:{d.get('port', '')}"
                      f"/{d.get('protocol', '')} {d.get('service', '')} "
                      f"{d.get('version', '')} conf={d.get('confidence', '')} "
                      f"os={d.get('os_hint', '')}").strip()
        elif event.kind == TECHNOLOGY_DETECTED:
            detail = f"{d.get('service', '')} ({d.get('category', '')})"
        elif event.kind == CERTIFICATE_DISCOVERED:
            detail = (f"{d.get('subject', '')} | {d.get('issuer', '')} | "
                      f"{d.get('not_valid_after', '')}").strip(" |")
        else:  # DISCOVERY_COMPLETED
            detail = (f"ips={d.get('ips', '')} open={d.get('open', '')} "
                      f"states={d.get('states', '')} "
                      f"profile={d.get('profile', '')}").strip()
        db.add_network_timeline(
            event.program_id, event.asset, event.kind,
            new_value=detail, source=self._source)


def _prune_sink(bus: NetworkEventBus, sink_key: tuple) -> None:
    """Drop a dead db's sink from the registry and the handler lists."""
    with bus._lock:
        sink = bus._sinks.pop(sink_key, None)
    if sink is not None:
        sink.detach()


def attach_timeline_sink(bus: NetworkEventBus, db, key: object = None) -> TimelineSink:
    """Subscribe a TimelineSink to ``bus`` once per (db, key) — idempotent.

    Returns the existing sink on repeat calls with the same (db, key). The
    sink is pruned automatically when ``db`` is garbage-collected, so a
    long-lived bus neither leaks closed databases nor loses events when
    CPython reuses the id() of a dead database for a new one.
    """
    sink_key = (id(db), key)
    stale: TimelineSink | None = None
    with bus._lock:
        existing = bus._sinks.get(sink_key)
        if existing is not None and existing.db is not None:
            return existing
        if existing is not None:  # registry entry outlived its database
            bus._sinks.pop(sink_key, None)
            stale = existing
        sink = TimelineSink(db)
        sink._bus = bus
        sink._key = key

        def _on_db_dead(_ref, _bus=bus, _sink_key=sink_key):
            _prune_sink(_bus, _sink_key)

        sink._db_ref = weakref.ref(db, _on_db_dead)
        bus._sinks[sink_key] = sink
        for kind in PERSISTED_KINDS:
            bus.subscribe(kind, sink)
    if stale is not None:
        stale.detach()
    return sink


def detach_timeline_sink(bus: NetworkEventBus, db, key: object = None) -> bool:
    """Remove the sink for (db, key) from ``bus``; True if one existed."""
    sink_key = (id(db), key)
    with bus._lock:
        sink = bus._sinks.pop(sink_key, None)
    if sink is None:
        return False
    sink.detach()
    return True


DEFAULT_BUS = NetworkEventBus()
