"""Intelligence layer integration (Phase 5).

The intelligence layer consumes *every* module's discoveries through
two paths that share the same correlation rules:

1. Live, via the platform event bus — discovery events published by
   any module (network bridge, ``KnowledgeService``, finding
   lifecycle) are recorded as intelligence and correlated as they
   arrive.
2. Bulk, via ``correlate_snapshot`` — the same rules run over the
   stored knowledge model, so stages that ran before attachment (or
   in another process) still feed reasoning.

Correlation outputs are persisted only through existing tables:
generic intel rows (``record_intel``), asset-graph relationships
(``relate``), and security hypotheses (``add_hypothesis``) shared
with the adaptive reasoning engine. No new tables.
"""

from __future__ import annotations

from typing import Any

from .events import (
    API_DISCOVERED,
    ASSET_DISCOVERED,
    AUTH_FLOW_DISCOVERED,
    CERTIFICATE_DISCOVERED,
    DEFAULT_BUS,
    ENDPOINT_DISCOVERED,
    FINDING_CANDIDATE_CREATED,
    HOST_DISCOVERED,
    HYPOTHESIS_GENERATED,
    KNOWLEDGE_CONTRIBUTED,
    SERVICE_IDENTIFIED,
    TECHNOLOGY_DETECTED,
    PlatformEventBus,
)
from .knowledge import KnowledgeService

_DISCOVERY_KINDS = (
    ASSET_DISCOVERED,
    HOST_DISCOVERED,
    SERVICE_IDENTIFIED,
    TECHNOLOGY_DETECTED,
    ENDPOINT_DISCOVERED,
    API_DISCOVERED,
    AUTH_FLOW_DISCOVERED,
    CERTIFICATE_DISCOVERED,
)

# Knowledge kinds whose co-presence on one asset is worth correlating.
_CORRELATION_KINDS = ("technology", "endpoint", "api", "service",
                      "auth_flow", "certificate")

_ATTACHED: dict[tuple[int, int], IntelligenceCorrelator] = {}


class IntelligenceCorrelator:
    """Correlate platform discoveries into intelligence records."""

    def __init__(self, db, bus: PlatformEventBus | None = None) -> None:
        self.db = db
        self.bus = bus or DEFAULT_BUS
        self.knowledge = KnowledgeService(db, self.bus)
        self._seen: set[tuple] = set()
        self.handler = None

    # -- live event path ---------------------------------------------------

    def handle(self, event) -> None:
        kind = _EVENT_KIND_BY_DISCOVERY.get(event.kind)
        if event.kind == KNOWLEDGE_CONTRIBUTED:
            kind = (event.data or {}).get("knowledge_kind")
        if event.kind == FINDING_CANDIDATE_CREATED:
            kind = "vulnerability"
        if not kind or not event.asset:
            return
        key = (event.program_id, kind, event.asset,
               event.source_module or "intelligence")
        if key in self._seen:
            return
        self._seen.add(key)
        data = dict(event.data or {})
        data.setdefault("via_event", event.kind)
        self.db.record_intel(event.program_id, event.asset, kind,
                             event.source_module or "intelligence",
                             event.confidence, _intel_data(data))
        if kind == "service":
            svc = data.get("data") or {}
            if isinstance(svc, dict) and svc.get("service"):
                try:
                    self.db.relate(event.program_id, "host", event.asset,
                                   "service",
                                   f"{event.asset}:{svc.get('port', '')}",
                                   "exposes", event.confidence)
                except Exception:
                    pass
        self.correlate_asset(event.program_id, event.asset)

    def attach(self) -> IntelligenceCorrelator:
        handler = self.make_handler()
        for event_kind in _DISCOVERY_KINDS:
            self.bus.subscribe(event_kind, handler)
        self.bus.subscribe(KNOWLEDGE_CONTRIBUTED, handler)
        self.bus.subscribe(FINDING_CANDIDATE_CREATED, handler)
        return self

    def make_handler(self):
        """Bus handler closure tagged for module-scoped unsubscribe."""

        def handler(event) -> None:
            self.handle(event)

        handler._module = "intelligence"  # type: ignore[attr-defined]
        self.handler = handler
        return handler

    # -- bulk correlation over stored knowledge -----------------------------

    def correlate_asset(self, program_id: int, asset: str) -> dict:
        """Apply correlation rules to one asset's stored knowledge.

        Emits (deduped by intel content where the store allows):
        - a ``correlation`` intel row listing the knowledge kinds
          present for the asset, when at least two correlate;
        - ``host --runs--> technology`` relationships for each known
          technology stack;
        - a misconfiguration hypothesis when a high-risk service and
          a technology are both known for the asset.
        """
        present: dict[str, list[dict]] = {}
        for kind in _CORRELATION_KINDS:
            try:
                rows = self.knowledge.query(program_id, kind, asset,
                                            limit=200)
            except Exception:
                rows = []
            if rows:
                present[kind] = rows
        summary: dict[str, Any] = {"asset": asset, "kinds": sorted(present),
                   "relationships": 0, "hypotheses": 0}
        if not present:
            return summary
        for tech in present.get("technology", []):
            name = tech.get("name")
            if name:
                try:
                    self.db.relate(program_id, "host", asset,
                                   "technology", str(name), "runs",
                                   int(tech.get("confidence") or 50))
                    summary["relationships"] += 1
                except Exception:
                    pass
        if len(present) >= 2:
            try:
                self.db.record_intel(
                    program_id, asset, "correlation", "intelligence", 60,
                    {"kinds": sorted(present),
                     "counts": {k: len(v) for k, v in present.items()}})
            except Exception:
                pass
        risky = [s for s in present.get("service", [])
                 if str(s.get("risk_level") or "").lower()
                 in ("high", "critical")]
        techs = [str(t.get("name")) for t in present.get("technology", [])
                 if t.get("name")]
        if risky and techs:
            svc = risky[0]
            try:
                self.db.add_hypothesis(
                    program_id, f"https://{asset}/", "misconfiguration",
                    f"{svc.get('service') or 'service'} exposed alongside "
                    f"{', '.join(techs[:3])} on {asset}",
                    rationale=("High-risk service and technology stack "
                               "co-observed by intelligence correlation"),
                    suggested_validation=("validate exposure through the "
                                          "finding lifecycle"),
                    priority=70)
                summary["hypotheses"] += 1
                self.bus.publish(
                    HYPOTHESIS_GENERATED, program_id, asset=asset,
                    source_module="intelligence",
                    data={"category": "misconfiguration"})
            except Exception:
                pass
        return summary

    def correlate_snapshot(self, program_id: int) -> dict:
        """Correlate every asset present in the knowledge model."""
        assets: set[str] = set()
        for kind in _CORRELATION_KINDS:
            for row in self.knowledge.query(program_id, kind, limit=500):
                asset = (row.get("asset_value") or row.get("asset")
                         or row.get("host") or "")
                if asset:
                    assets.add(str(asset))
        results = [self.correlate_asset(program_id, asset)
                   for asset in sorted(assets)]
        return {"assets": len(results),
                "relationships": sum(r["relationships"] for r in results),
                "hypotheses": sum(r["hypotheses"] for r in results),
                "results": results}

    # -- recommendations -----------------------------------------------------

    def recommendations(self, program_id: int, limit: int = 20) -> list[dict]:
        """Ranked next actions derived from the knowledge snapshot."""
        snapshot = self.knowledge.snapshot(program_id)
        counts = {kind: section["count"]
                  for kind, section in snapshot["kinds"].items()}
        out: list[dict] = []

        def add(priority: int, action: str, module: str, reason: str):
            out.append({"priority": priority, "action": action,
                        "module": module, "reason": reason})

        if counts.get("asset") and not counts.get("technology"):
            add(90, "Run technology detection against known assets",
                "technologies", "assets known, no technologies recorded")
        if counts.get("technology") and not counts.get("endpoint"):
            add(80, "Crawl known technologies to discover endpoints",
                "crawler", "technologies known, no endpoints recorded")
        if counts.get("endpoint") and not counts.get("api"):
            add(60, "Probe endpoints for API surface",
                "api", "endpoints known, no APIs recorded")
        if counts.get("service") and not counts.get("technology"):
            add(70, "Fingerprint exposed services",
                "network", "services known, no technologies recorded")
        try:
            open_hypotheses = self.db.list_hypotheses(
                program_id, status="open", limit=100)
        except Exception:
            open_hypotheses = []
        if open_hypotheses:
            add(85, f"Investigate {len(open_hypotheses)} open hypotheses",
                "adaptive-reasoning",
                "hypotheses awaiting validation")
        try:
            candidates = self.db.list_vuln_candidates(
                program_id, status="candidate", limit=100)
        except Exception:
            candidates = []
        if candidates:
            add(95, f"Validate {len(candidates)} pending candidates",
                "validate", "candidates awaiting validation")
        out.sort(key=lambda r: -r["priority"])
        return out[:limit]


_EVENT_KIND_BY_DISCOVERY = {
    "asset.discovered": "asset",
    "host.discovered": "host",
    "service.identified": "service",
    "technology.detected": "technology",
    "endpoint.discovered": "endpoint",
    "api.discovered": "api",
    "certificate.discovered": "certificate",
    "auth_flow.discovered": "auth_flow",
}


def attach_intelligence(db, bus: PlatformEventBus | None = None
                        ) -> IntelligenceCorrelator:
    """Attach the intelligence correlator to a bus (Phase 5 seam).

    Returns the correlator; its ``handler`` is tagged
    ``_module="intelligence"`` for module-scoped unsubscribe.
    Attachment is idempotent per (database, bus) pair so process
    entry points (GUI lifespan, workflow stages) can call it freely.
    """
    bus = bus or DEFAULT_BUS
    key = (id(db), id(bus))
    if key in _ATTACHED:
        return _ATTACHED[key]
    correlator = IntelligenceCorrelator(db, bus)
    correlator.attach()
    _ATTACHED[key] = correlator
    return correlator


def attach_platform(db, bus: PlatformEventBus | None = None
                    ) -> IntelligenceCorrelator:
    """Attach all platform intelligence consumers to the bus."""
    return attach_intelligence(db, bus)


def _intel_data(data: dict) -> dict:
    inner = data.get("data")
    if isinstance(inner, dict) and inner:
        merged = dict(inner)
        merged.setdefault("via_event", data.get("via_event"))
        return merged
    return data
