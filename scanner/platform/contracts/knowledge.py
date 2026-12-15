"""Shared assessment knowledge model (Phase 3 + Phase 9).

One contribution API for every module. ``contribute`` persists to the
platform's existing tables — the generic intel store for every kind,
plus the domain recorder when the kind has one (technology stacks,
endpoints, APIs, relationships, network services, evidence) — and
publishes the matching discovery event. ``query`` reads back through
the same kind vocabulary, and ``snapshot`` summarizes current
understanding for reasoning, reporting, and the GUI.

No new tables: history/confidence/timestamps come from the existing
intel, timeline, first_seen/last_seen, and relation records.
"""

from __future__ import annotations

from .events import (
    API_DISCOVERED,
    ASSET_DISCOVERED,
    AUTH_FLOW_DISCOVERED,
    CERTIFICATE_DISCOVERED,
    DEFAULT_BUS,
    ENDPOINT_DISCOVERED,
    EVIDENCE_COLLECTED,
    HOST_DISCOVERED,
    KNOWLEDGE_CONTRIBUTED,
    MOBILE_APP_DISCOVERED,
    MOBILE_COMPONENT_DISCOVERED,
    SERVICE_IDENTIFIED,
    TECHNOLOGY_DETECTED,
    PlatformEventBus,
)

_DISCOVERY_EVENT_BY_KIND = {
    "asset": ASSET_DISCOVERED,
    "host": HOST_DISCOVERED,
    "service": SERVICE_IDENTIFIED,
    "technology": TECHNOLOGY_DETECTED,
    "endpoint": ENDPOINT_DISCOVERED,
    "api": API_DISCOVERED,
    "certificate": CERTIFICATE_DISCOVERED,
    "auth_flow": AUTH_FLOW_DISCOVERED,
    "evidence": EVIDENCE_COLLECTED,
    "mobile_app": MOBILE_APP_DISCOVERED,
    "mobile_component": MOBILE_COMPONENT_DISCOVERED,
}

_EVENT_KIND_BY_DISCOVERY = {v: k for k, v in _DISCOVERY_EVENT_BY_KIND.items()
                            if k != "evidence"}


class KnowledgeService:
    def __init__(self, db, bus: PlatformEventBus | None = None) -> None:
        self.db = db
        self.bus = bus or DEFAULT_BUS

    # -- contribution ----------------------------------------------------

    def _domain_record(self, program_id: int, kind: str, asset: str,
                       source_module: str, data: dict,
                       confidence: int) -> int | None:
        db = self.db
        try:
            if kind == "technology" and data.get("name"):
                return db.record_technology_stack(
                    program_id, asset, str(data["name"]),
                    category=str(data.get("category") or "framework"),
                    version=str(data.get("version") or ""),
                    method=str(data.get("method") or "signature"),
                    confidence=confidence, source=source_module)
            if kind == "endpoint" and data.get("path"):
                return db.add_endpoint(
                    program_id, str(data.get("method") or "GET"),
                    str(data["path"]), params=data.get("params"),
                    auth=str(data.get("auth") or "unknown"),
                    source=source_module)
            if kind == "api" and data.get("path"):
                return db.add_api_endpoint(
                    program_id, str(data.get("method") or "GET"),
                    str(data["path"]), params=data.get("params"),
                    auth=str(data.get("auth") or "unknown"),
                    source=source_module)
            if kind == "service" and data.get("port") and data.get("ip"):
                return db.record_network_service(
                    program_id, asset, str(data["ip"]), int(data["port"]),
                    str(data.get("protocol") or "tcp"),
                    str(data.get("service") or ""),
                    str(data.get("category") or ""),
                    str(data.get("version") or ""),
                    str(data.get("risk_level") or "informational"),
                    confidence)
            if kind == "relationship" and data.get("src_value"):
                return db.relate(
                    program_id,
                    str(data.get("src_type") or "asset"),
                    str(data["src_value"]),
                    str(data.get("dst_type") or "asset"),
                    str(data.get("dst_value") or ""),
                    str(data.get("relation") or "related_to"),
                    confidence)
            if kind == "evidence" and data.get("path"):
                return db.create_evidence(
                    program_id, str(data.get("evidence_kind") or "note"),
                    str(data["path"]), str(data.get("sha256") or ""),
                    int(data.get("size") or 0),
                    mime=str(data.get("mime") or ""),
                    tags=data.get("tags"), metadata=data.get("metadata"))
        except Exception:
            return None
        return None

    def contribute(self, program_id: int, kind: str, asset: str,
                   source_module: str, data: dict | None = None,
                   confidence: int = 50) -> dict:
        """Persist one knowledge contribution and publish its event."""
        data = dict(data or {})
        intel_id = self.db.record_intel(
            program_id, asset, kind, source_module, confidence, data)
        domain_id = self._domain_record(
            program_id, kind, asset, source_module, data, confidence)
        # Convenience relation: host exposes service when both known.
        relation_id = None
        if kind == "service" and data.get("service"):
            try:
                relation_id = self.db.relate(
                    program_id, "host", asset, "service",
                    f"{asset}:{data.get('port', '')}", "exposes",
                    confidence)
            except Exception:
                relation_id = None
        published = [KNOWLEDGE_CONTRIBUTED]
        self.bus.publish(
            KNOWLEDGE_CONTRIBUTED, program_id, asset=asset,
            source_module=source_module,
            data={"knowledge_kind": kind, "intel_id": intel_id,
                  "data": data}, confidence=confidence)
        discovery = _DISCOVERY_EVENT_BY_KIND.get(kind)
        if discovery:
            published.append(discovery)
            self.bus.publish(
                discovery, program_id, asset=asset,
                source_module=source_module,
                data={"knowledge_kind": kind, "intel_id": intel_id,
                      "data": data}, confidence=confidence)
        return {"intel_id": intel_id, "domain_id": domain_id,
                "relation_id": relation_id, "kind": kind,
                "asset": asset, "events": published}

    # -- consumption ------------------------------------------------------

    def query(self, program_id: int, kind: str, asset: str | None = None,
              limit: int = 200) -> list[dict]:
        db = self.db
        try:
            if kind == "asset":
                rows = db.list_targets(program_id, limit=limit)
                if asset:
                    rows = [r for r in rows
                            if r.get("value") == asset]
                return rows
            if kind == "host":
                rows = db.list_network_assets(program_id, limit=limit)
                if asset:
                    rows = [r for r in rows
                            if asset in (r.get("asset_value"), r.get("ip"))]
                return rows
            if kind == "service":
                return db.list_network_services(program_id, asset,
                                                limit=limit)
            if kind == "technology":
                return db.list_technology_stacks(program_id, asset,
                                                 limit=limit)
            if kind == "endpoint":
                rows = db.list_endpoints(program_id, limit=limit)
                if asset:
                    rows = [r for r in rows if asset in str(
                        r.get("path") or r.get("url") or "")]
                return rows
            if kind == "api":
                return db.list_api_endpoints(program_id, limit=limit)
            if kind == "finding":
                return db.list_findings(limit=limit, program_id=program_id)
            if kind == "vulnerability":
                return db.list_vuln_candidates(program_id, limit=limit)
            if kind == "evidence":
                return db.list_evidence_records(program_id, limit=limit)
            if kind == "relationship":
                return db.list_relations(program_id, limit=limit,
                                         asset_value=asset)
        except Exception:
            pass
        return db.list_intel(program_id, kind=kind, asset_value=asset,
                             limit=limit)

    def snapshot(self, program_id: int) -> dict:
        """Current platform understanding: counts + samples per kind."""
        kinds = ("asset", "host", "service", "technology", "endpoint",
                 "api", "finding", "vulnerability", "evidence",
                 "relationship", "certificate", "parameter",
                 "javascript", "auth_flow", "observation",
                 "mobile_app", "mobile_component")
        sections: dict[str, dict] = {}
        for kind in kinds:
            rows = self.query(program_id, kind, limit=200)
            sections[kind] = {"count": len(rows), "sample": rows[:5]}
        return {"program_id": program_id, "kinds": sections,
                "total": sum(s["count"] for s in sections.values())}

    # -- history / change detection (Phase 9) ------------------------------

    def history(self, program_id: int, asset: str | None = None,
                kind: str | None = None, limit: int = 500) -> list[dict]:
        """Chronological knowledge history for continuity across runs.

        Rows come from the intel store (every contribution is stamped
        by the database) so historical comparison and change
        detection work over the same records modules wrote.
        """
        rows = self.db.list_intel(program_id, kind=kind,
                                  asset_value=asset, limit=limit)
        rows.sort(key=lambda r: str(r.get("fetched_at") or ""))
        return rows

    def changes_since(self, program_id: int, since: str,
                      kind: str | None = None,
                      asset: str | None = None) -> list[dict]:
        """Knowledge added at or after ISO timestamp ``since``."""
        rows = self.history(program_id, asset=asset, kind=kind, limit=2000)
        return [r for r in rows
                if str(r.get("fetched_at") or "") >= since]


def attach_intelligence(db, bus: PlatformEventBus | None = None):
    """Phase 5 seam: discovery events become intelligence records.

    Delegates to the full intelligence correlator
    (``contracts.intelligence``), which records deduped intel rows
    and correlates co-observed knowledge per asset. Returns the
    correlator whose ``handler`` is tagged ``_module="intelligence"``.
    """
    from .intelligence import attach_intelligence as _attach

    return _attach(db, bus)
