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
    _lock: threading.Lock = field(default_factory=threading.Lock)
    errors: list[tuple[str, str]] = field(default_factory=list)
    _history_size: int = 1000
    _history: deque = field(default_factory=deque, repr=False, compare=False)
    _sink_keys: set = field(default_factory=set, repr=False, compare=False)

    def __post_init__(self) -> None:
        self._history = deque(self._history,
                              maxlen=max(0, int(self._history_size or 0)))

    def subscribe(self, kind: str, handler: Handler) -> Handler:
        with self._lock:
            self._handlers.setdefault(kind, []).append(handler)
        return handler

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
    """

    def __init__(self, db, source: str = "network") -> None:
        self._db = db
        self._source = source

    def __call__(self, event: NetworkEvent) -> None:
        if self._db is None or event.kind not in PERSISTED_KINDS:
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
        self._db.add_network_timeline(
            event.program_id, event.asset, event.kind,
            new_value=detail, source=self._source)


def attach_timeline_sink(bus: NetworkEventBus, db, key: object = None) -> TimelineSink:
    """Subscribe a TimelineSink to ``bus`` once per (db, key) — idempotent."""
    sink_key = (id(db), key)
    with bus._lock:
        if sink_key in bus._sink_keys:
            return None  # type: ignore[return-value]
        bus._sink_keys.add(sink_key)
    sink = TimelineSink(db)
    for kind in PERSISTED_KINDS:
        bus.subscribe(kind, sink)
    return sink


DEFAULT_BUS = NetworkEventBus()
