"""Universal platform event system (Phase 4).

One envelope, one bus. Modules publish meaningful events
(``service.identified``, ``endpoint.discovered``, ``task.completed``,
``finding.confidence_updated``...) and subscribe by kind or wildcard —
no direct module-to-module dependencies. Handler exceptions are
isolated (recorded in ``bus.errors``) so a faulty subscriber never
breaks a producer, mirroring the network event bus contract.

The bus also bridges the network subsystem's events
(``scanner.platform.network.events``) onto platform kinds so port
discovery participates without redesign.
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

WILDCARD = "*"
RECENT_LIMIT = 500

# Discovery events
ASSET_DISCOVERED = "asset.discovered"
HOST_DISCOVERED = "host.discovered"
HOST_UNAVAILABLE = "host.unavailable"
SERVICE_IDENTIFIED = "service.identified"
PORT_DISCOVERED = "port.discovered"
PORT_STATE_CHANGED = "port.state_changed"
TECHNOLOGY_DETECTED = "technology.detected"
ENDPOINT_DISCOVERED = "endpoint.discovered"
API_DISCOVERED = "api.discovered"
CERTIFICATE_DISCOVERED = "certificate.discovered"
DISCOVERY_COMPLETED = "discovery.completed"
MOBILE_APP_DISCOVERED = "mobile.app_discovered"
MOBILE_COMPONENT_DISCOVERED = "mobile.component_discovered"
MOBILE_ANALYZED = "mobile.app_analyzed"
# Assessment events
AUTH_FLOW_DISCOVERED = "auth_flow.discovered"
AUTHORIZATION_RELATIONSHIP = "authorization.relationship_identified"
SUSPICIOUS_BEHAVIOR = "suspicious_behavior.detected"
EVIDENCE_COLLECTED = "evidence.collected"
FINDING_CONFIDENCE_UPDATED = "finding.confidence_updated"
FINDING_OBSERVATION_RECORDED = "finding.observation_recorded"
FINDING_CANDIDATE_CREATED = "finding.candidate_created"
FINDING_CONFIRMED = "finding.confirmed"
KNOWLEDGE_CONTRIBUTED = "knowledge.contributed"
HYPOTHESIS_GENERATED = "hypothesis.generated"
# Workflow events
TASK_CREATED = "task.created"
TASK_COMPLETED = "task.completed"
ANALYSIS_REQUIRED = "analysis.required"
VALIDATION_REQUESTED = "validation.requested"

EVENT_KINDS = (
    ASSET_DISCOVERED, HOST_DISCOVERED, HOST_UNAVAILABLE,
    SERVICE_IDENTIFIED, PORT_DISCOVERED, PORT_STATE_CHANGED,
    TECHNOLOGY_DETECTED, ENDPOINT_DISCOVERED, API_DISCOVERED,
    CERTIFICATE_DISCOVERED, DISCOVERY_COMPLETED,
    MOBILE_APP_DISCOVERED, MOBILE_COMPONENT_DISCOVERED, MOBILE_ANALYZED,
    AUTH_FLOW_DISCOVERED, AUTHORIZATION_RELATIONSHIP,
    SUSPICIOUS_BEHAVIOR, EVIDENCE_COLLECTED,
    FINDING_CONFIDENCE_UPDATED, FINDING_OBSERVATION_RECORDED,
    FINDING_CANDIDATE_CREATED, FINDING_CONFIRMED,
    KNOWLEDGE_CONTRIBUTED, HYPOTHESIS_GENERATED,
    TASK_CREATED, TASK_COMPLETED, ANALYSIS_REQUIRED,
    VALIDATION_REQUESTED,
)

# Network-subsystem event kinds -> platform kinds.
NETWORK_KIND_MAP = {
    "host_discovered": HOST_DISCOVERED,
    "port_discovered": PORT_DISCOVERED,
    "port_state_changed": PORT_STATE_CHANGED,
    "service_identified": SERVICE_IDENTIFIED,
    "technology_detected": TECHNOLOGY_DETECTED,
    "certificate_discovered": CERTIFICATE_DISCOVERED,
    "discovery_completed": DISCOVERY_COMPLETED,
}


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class PlatformEvent:
    kind: str
    program_id: int
    asset: str = ""
    source_module: str = ""
    data: dict = field(default_factory=dict)
    confidence: int = 50
    created_at: str = field(default_factory=_now)

    # -- compatibility aliases with the infra EventBus event model ----------
    @property
    def type(self) -> str:
        return self.kind

    @property
    def event_type(self) -> str:
        return self.kind

    @property
    def payload(self) -> Any:
        return self.data

    @property
    def source_component(self) -> str:
        return self.source_module

    @property
    def source_task(self) -> Any:
        if isinstance(self.data, dict):
            return self.data.get("task_id")
        return None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "program_id": self.program_id,
            "asset": self.asset,
            "source_module": self.source_module,
            "data": self.data,
            "confidence": self.confidence,
            "created_at": self.created_at,
        }


Handler = Callable[[PlatformEvent], None]


@dataclass
class PlatformEventBus:
    _handlers: dict[str, list[Handler]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _recent: deque = field(default_factory=lambda: deque(maxlen=RECENT_LIMIT))
    errors: list[tuple[str, str]] = field(default_factory=list)

    def subscribe(self, kind: str, handler: Handler,
                  component: str = "") -> Handler:
        if component and getattr(handler, "_module", None) is None:
            try:
                handler._module = component  # type: ignore[attr-defined]
            except Exception:
                pass
        with self._lock:
            self._handlers.setdefault(kind, []).append(handler)
        return handler

    def unsubscribe(self, token: Any) -> bool:
        """Remove a handler previously returned by ``subscribe``."""
        removed = False
        with self._lock:
            for handlers in self._handlers.values():
                keep = [h for h in handlers if h is not token]
                if len(keep) != len(handlers):
                    removed = True
                    handlers[:] = keep
        return removed

    def unsubscribe_module(self, module: str) -> int:
        """Remove handlers registered for a module (plugin reload)."""
        removed = 0
        with self._lock:
            for handlers in self._handlers.values():
                keep = [h for h in handlers
                        if getattr(h, "_module", None) != module]
                removed += len(handlers) - len(keep)
                handlers[:] = keep
        return removed

    def publish(self, kind: str, program_id: int = 0, asset: str = "",
                source_module: str = "", data: dict | None = None,
                confidence: int = 50, **legacy: Any) -> PlatformEvent:
        # Accept the infra EventBus kwargs (payload=, source_component=,
        # source_task=) so modules written against either bus can publish.
        if data is None and legacy.get("payload") is not None:
            payload = legacy.get("payload")
            data = payload if isinstance(payload, dict) else {"payload": payload}
        if not source_module and legacy.get("source_component"):
            source_module = str(legacy.get("source_component"))
        if not program_id and legacy.get("program_id") is not None:
            try:
                program_id = int(legacy.get("program_id") or 0)
            except (TypeError, ValueError):
                program_id = 0
        merged = dict(data or {})
        if legacy.get("source_task") and "task_id" not in merged:
            merged["task_id"] = legacy.get("source_task")
        event = PlatformEvent(
            kind=kind, program_id=program_id, asset=asset,
            source_module=source_module, data=merged,
            confidence=confidence)
        self.emit(event)
        return event

    def emit(self, event: PlatformEvent) -> int:
        with self._lock:
            self._recent.append(event)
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

    def bridge_network_event(self, kind: str, program_id: int,
                             asset: str = "", data: dict | None = None,
                             source_module: str = "network") -> PlatformEvent:
        platform_kind = NETWORK_KIND_MAP.get(kind, kind)
        return self.publish(platform_kind, program_id, asset=asset,
                            source_module=source_module, data=data)

    def recent(self, kind: str | None = None,
               limit: int = 100) -> list[dict]:
        with self._lock:
            events = list(self._recent)
        if kind:
            events = [e for e in events if e.kind == kind]
        return [e.to_dict() for e in events[-max(1, int(limit)):]]


DEFAULT_BUS = PlatformEventBus()
