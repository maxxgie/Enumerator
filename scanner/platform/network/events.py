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

    def subscribe(self, kind: str, handler: Handler) -> Handler:
        with self._lock:
            self._handlers.setdefault(kind, []).append(handler)
        return handler

    def emit(self, event: NetworkEvent) -> int:
        with self._lock:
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


DEFAULT_BUS = NetworkEventBus()
