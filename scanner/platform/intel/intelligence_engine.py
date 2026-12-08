"""Enhanced Intelligence Engine with Knowledge Graph, Correlation, and Reasoning."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope
from ...core.db import (
    IntelAsset,
    IntelRelationship,
    IntelRecord,
    IntelSnapshot,
    IntelChange,
    FindingCorrelation,
    EvidenceRecord,
    ReasoningRecord,
    EntityResolution,
    IntelResearchNote,
    IntelEvent,
    IntelPipeline,
    Application,
)
from ...security.engine import SecurityContext, ModuleOutput


def _now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def normalize_url(url: str) -> str:
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url.strip())
        return f"{parsed.scheme}://{parsed.netloc.lower().rstrip('.')}{parsed.path.rstrip('/')}"
    except Exception:
        return url.strip().lower()


def normalize_path(path: str) -> str:
    return path.strip().rstrip("/")


def normalize_parameter(param: str) -> str:
    return param.strip().lower()


@dataclass
class KnowledgeGraph:
    """Graph-based relationship engine for intelligence assets."""
    db: Database
    program_id: int

    def add_asset(
        self,
        asset_type: str,
        value: str,
        label: str = "",
        description: str = "",
        criticality: int = 0,
        source_module: str = "",
        confidence: int = 50,
        metadata: dict | None = None,
    ) -> int:
        """Add or update an intelligence asset."""
        normalized = normalize_asset(value)
        with self.db.session_factory() as session:
            existing = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id,
                IntelAsset.asset_type == asset_type,
                IntelAsset.normalized_value == normalized,
            ).first()

            if existing:
                existing.value = value
                existing.label = label
                existing.description = description
                existing.criticality = max(existing.criticality, criticality)
                existing.confidence = max(existing.confidence, confidence)
                existing.source_module = source_module
                existing.metadata = json.dumps({**(json.loads(existing.metadata) if existing.metadata else {}), **(metadata or {})})
                existing.last_seen = _now()
                existing.updated_at = _now()
                session.commit()
                return existing.id

            asset = IntelAsset(
                program_id=self.program_id,
                asset_type=asset_type,
                value=value,
                normalized_value=normalized,
                label=label,
                description=description,
                criticality=criticality,
                source_module=source_module,
                confidence=confidence,
                metadata=json.dumps(metadata or {}),
                first_seen=_now(),
                last_seen=_now(),
            )
            session.add(asset)
            session.commit()
            session.refresh(asset)
            return asset.id

    def add_relationship(
        self,
        src_asset_id: int,
        dst_asset_id: int,
        relationship_type: str,
        confidence: int = 50,
        evidence: dict | None = None,
        source_module: str = "",
        metadata: dict | None = None,
    ) -> int:
        """Add a relationship between two assets."""
        with self.db.session_factory() as session:
            existing = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id,
                IntelRelationship.src_asset_id == src_asset_id,
                IntelRelationship.dst_asset_id == dst_asset_id,
                IntelRelationship.relationship_type == relationship_type,
            ).first()

            if existing:
                existing.confidence = max(existing.confidence, confidence)
                existing.evidence = json.dumps({**(json.loads(existing.evidence) if existing.evidence else {}), **(evidence or {})})
                existing.metadata = json.dumps({**(json.loads(existing.metadata) if existing.metadata else {}), **(metadata or {})})
                existing.updated_at = _now()
                session.commit()
                return existing.id

            rel = IntelRelationship(
                program_id=self.program_id,
                src_asset_id=src_asset_id,
                dst_asset_id=dst_asset_id,
                relationship_type=relationship_type,
                confidence=confidence,
                evidence=json.dumps(evidence or {}),
                source_module=source_module,
                metadata=json.dumps(metadata or {}),
            )
            session.add(rel)
            session.commit()
            session.refresh(rel)
            return rel.id

    def relate_by_value(
        self,
        src_type: str,
        src_value: str,
        dst_type: str,
        dst_value: str,
        relationship_type: str,
        confidence: int = 50,
        evidence: dict | None = None,
        source_module: str = "",
    ) -> int | None:
        """Add relationship using asset values (creates assets if needed)."""
        src_id = self._get_or_create_asset_id(src_type, src_value, source_module)
        dst_id = self._get_or_create_asset_id(dst_type, dst_value, source_module)
        if src_id and dst_id:
            return self.add_relationship(src_id, dst_id, relationship_type, confidence, evidence, source_module)
        return None

    def _get_or_create_asset_id(self, asset_type: str, value: str, source_module: str) -> int | None:
        if not value:
            return None
        normalized = normalize_asset(value)
        with self.db.session_factory() as session:
            existing = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id,
                IntelAsset.asset_type == asset_type,
                IntelAsset.normalized_value == normalized,
            ).first()
            if existing:
                return existing.id
        return self.add_asset(asset_type, value, source_module=source_module)

    def get_neighbors(self, asset_id: int, depth: int = 1) -> dict[str, Any]:
        """Get graph neighbors up to specified depth."""
        visited = set()
        nodes = {}
        edges = []

        def traverse(current_id: int, current_depth: int):
            if current_id in visited or current_depth > depth:
                return
            visited.add(current_id)

            with self.db.session_factory() as session:
                asset = session.query(IntelAsset).filter(IntelAsset.id == current_id).first()
                if asset:
                    nodes[current_id] = {
                        "id": asset.id,
                        "type": asset.asset_type,
                        "value": asset.value,
                        "label": asset.label,
                        "criticality": asset.criticality,
                    }

                rels = session.query(IntelRelationship).filter(
                    (IntelRelationship.src_asset_id == current_id) |
                    (IntelRelationship.dst_asset_id == current_id)
                ).all()

                for rel in rels:
                    other_id = rel.dst_asset_id if rel.src_asset_id == current_id else rel.src_asset_id
                    edges.append({
                        "source": rel.src_asset_id,
                        "target": rel.dst_asset_id,
                        "relation": rel.relationship_type,
                        "confidence": rel.confidence,
                    })
                    if other_id not in visited:
                        traverse(other_id, current_depth + 1)

        traverse(asset_id, 0)
        return {"nodes": list(nodes.values()), "edges": edges}

    def find_paths(self, src_asset_id: int, dst_asset_id: int, max_depth: int = 4) -> list[list[dict]]:
        """Find paths between two assets using BFS."""
        with self.db.session_factory() as session:
            adj = {}
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id
            ).all()
            for rel in rels:
                adj.setdefault(rel.src_asset_id, []).append((rel.dst_asset_id, rel))
                adj.setdefault(rel.dst_asset_id, []).append((rel.src_asset_id, rel))

            paths = []
            queue = [(src_asset_id, [src_asset_id], [])]

            while queue and len(paths) < 10:
                current, path, edges = queue.pop(0)
                if len(path) > max_depth:
                    continue
                if current == dst_asset_id:
                    paths.append(edges)
                    continue
                for neighbor, rel in adj.get(current, []):
                    if neighbor not in path:
                        queue.append((neighbor, path + [neighbor], edges + [{
                            "source": rel.src_asset_id,
                            "target": rel.dst_asset_id,
                            "relation": rel.relationship_type,
                            "confidence": rel.confidence,
                        }]))
            return paths

    def get_subgraph(self, asset_ids: list[int]) -> dict[str, Any]:
        """Get subgraph induced by given asset IDs."""
        nodes = {}
        edges = []
        with self.db.session_factory() as session:
            assets = session.query(IntelAsset).filter(IntelAsset.id.in_(asset_ids)).all()
            for asset in assets:
                nodes[asset.id] = {
                    "id": asset.id,
                    "type": asset.asset_type,
                    "value": asset.value,
                    "label": asset.label,
                    "criticality": asset.criticality,
                }

            rels = session.query(IntelRelationship).filter(
                IntelRelationship.src_asset_id.in_(asset_ids),
                IntelRelationship.dst_asset_id.in_(asset_ids),
            ).all()
            for rel in rels:
                edges.append({
                    "source": rel.src_asset_id,
                    "target": rel.dst_asset_id,
                    "relation": rel.relationship_type,
                    "confidence": rel.confidence,
                })
        return {"nodes": list(nodes.values()), "edges": edges}

    def get_assets_by_type(self, asset_type: str) -> list[dict]:
        """Get all assets of a specific type."""
        with self.db.session_factory() as session:
            assets = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id,
                IntelAsset.asset_type == asset_type,
            ).all()
            return [
                {
                    "id": a.id,
                    "value": a.value,
                    "label": a.label,
                    "criticality": a.criticality,
                    "confidence": a.confidence,
                    "source_module": a.source_module,
                    "metadata": json.loads(a.metadata) if a.metadata else {},
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                }
                for a in assets
            ]

    def get_graph(self, asset_type: str | None = None, asset_value: str | None = None, depth: int = 2) -> dict[str, Any]:
        """Get full graph or filtered subgraph."""
        with self.db.session_factory() as session:
            query = session.query(IntelAsset).filter(IntelAsset.program_id == self.program_id)
            if asset_type:
                query = query.filter(IntelAsset.asset_type == asset_type)
            if asset_value:
                query = query.filter(IntelAsset.value == asset_value)
            assets = query.all()
            asset_ids = [a.id for a in assets]
            
            # If asset_value provided, also get neighbors
            if asset_value and depth > 0:
                # Get neighbors up to depth
                current_ids = set(asset_ids)
                for _ in range(depth):
                    rels = session.query(IntelRelationship).filter(
                        IntelRelationship.program_id == self.program_id,
                        (IntelRelationship.src_asset_id.in_(current_ids)) |
                        (IntelRelationship.dst_asset_id.in_(current_ids))
                    ).all()
                    new_ids = set()
                    for rel in rels:
                        new_ids.add(rel.src_asset_id)
                        new_ids.add(rel.dst_asset_id)
                    current_ids.update(new_ids)
                asset_ids = list(current_ids)
                assets = session.query(IntelAsset).filter(IntelAsset.id.in_(asset_ids)).all()
            
            nodes = {}
            for asset in assets:
                nodes[asset.id] = {
                    "id": asset.id,
                    "type": asset.asset_type,
                    "value": asset.value,
                    "label": asset.label,
                    "criticality": asset.criticality,
                    "confidence": asset.confidence,
                    "source_module": asset.source_module,
                    "metadata": json.loads(asset.metadata) if asset.metadata else {},
                    "first_seen": asset.first_seen,
                    "last_seen": asset.last_seen,
                }
            
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id,
                IntelRelationship.src_asset_id.in_(asset_ids),
                IntelRelationship.dst_asset_id.in_(asset_ids),
            ).all()
            edges = []
            for rel in rels:
                edges.append({
                    "source": rel.src_asset_id,
                    "target": rel.dst_asset_id,
                    "relation": rel.relationship_type,
                    "confidence": rel.confidence,
                    "evidence": json.loads(rel.evidence) if rel.evidence else {},
                })
            return {"nodes": list(nodes.values()), "edges": edges}

    def export(self, format: str = "json") -> dict[str, Any]:
        """Export full intelligence graph."""
        graph = self.get_graph()
        if format == "json":
            return graph
        elif format == "graphml":
            # Simple GraphML export
            lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                     '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                     '  <graph id="G" edgedefault="directed">']
            for node in graph["nodes"]:
                lines.append(f'    <node id="{node["id"]}">')
                lines.append(f'      <data key="type">{node["type"]}</data>')
                lines.append(f'      <data key="value">{node["value"]}</data>')
                lines.append(f'      <data key="label">{node["label"]}</data>')
                lines.append('    </node>')
            for edge in graph["edges"]:
                lines.append(f'    <edge source="{edge["source"]}" target="{edge["target"]}">')
                lines.append(f'      <data key="relation">{edge["relation"]}</data>')
                lines.append(f'      <data key="confidence">{edge["confidence"]}</data>')
                lines.append('    </edge>')
            lines.extend(['  </graph>', '</graphml>'])
            return {"graphml": "\n".join(lines)}
        else:
            return graph


@dataclass
class ModuleNormalizer:
    """Normalizes module outputs into intelligence records."""
    db: Database
    program_id: int
    graph: KnowledgeGraph

    def normalize_dns_discovery(self, asset: str, results: list[dict], source: str = "dns") -> list[int]:
        """Normalize DNS discovery results into assets and relationships."""
        record_ids = []
        for r in results:
            host = normalize_asset(r.get("subdomain", ""))
            if not host or not valid_hostname(host):
                continue
            asset_id = self.graph.add_asset(
                asset_type="subdomain",
                value=host,
                source_module=source,
                confidence=int(r.get("confidence", 50) or 50),
                metadata={"service": r.get("matched_service")},
            )
            record_id = self._create_record(
                asset_id=asset_id,
                source_module=source,
                record_type="discovery",
                title=f"Subdomain discovered: {host}",
                data=r,
                confidence=int(r.get("confidence", 50) or 50),
            )
            record_ids.append(record_id)

            for c in r.get("cname_chain", []):
                self.graph.relate_by_value("subdomain", host, "domain", c, "cname", 90, source_module=source)
            if r.get("final_target"):
                self.graph.relate_by_value("subdomain", host, "domain", r["final_target"], "resolves_to", 80, source_module=source)
            if r.get("matched_service"):
                self.graph.relate_by_value("subdomain", host, "technology", r["matched_service"], "hosted_by", 70, source_module=source)
        return record_ids

    def normalize_http_response(self, asset: str, response: dict, source: str = "http") -> int:
        """Normalize HTTP response into intelligence records."""
        asset_id = self.graph.add_asset(
            asset_type="page",
            value=response.get("url", asset),
            source_module=source,
            confidence=80,
            metadata={
                "status": response.get("status"),
                "title": response.get("title", ""),
                "server": response.get("server", ""),
            },
        )
        return self._create_record(
            asset_id=asset_id,
            source_module=source,
            record_type="analysis",
            title=f"HTTP response: {response.get('status')}",
            data=response,
            confidence=80,
        )

    def normalize_technology(self, asset: str, tech: dict, source: str = "tech_detector") -> int:
        """Normalize technology detection."""
        asset_id = self.graph.add_asset(
            asset_type="technology",
            value=tech.get("name", ""),
            label=tech.get("category", "other"),
            source_module=source,
            confidence=int(tech.get("confidence", 50)),
            metadata=tech,
        )
        self.graph.relate_by_value("page", asset, "technology", tech.get("name", ""), "uses", 70, source_module=source)
        return self._create_record(
            asset_id=asset_id,
            source_module=source,
            record_type="analysis",
            title=f"Technology detected: {tech.get('name')}",
            data=tech,
            confidence=int(tech.get("confidence", 50)),
        )

    def normalize_api_endpoint(self, asset: str, endpoint: dict, source: str = "api_discovery") -> int:
        """Normalize API endpoint discovery."""
        path = normalize_path(endpoint.get("path", ""))
        method = endpoint.get("method", "GET").upper()
        asset_id = self.graph.add_asset(
            asset_type="api_endpoint",
            value=f"{method} {path}",
            label=endpoint.get("auth_type", "unknown"),
            source_module=source,
            confidence=80,
            metadata=endpoint,
        )
        self.graph.relate_by_value("page", asset, "api_endpoint", f"{method} {path}", "exposes", 80, source_module=source)
        return self._create_record(
            asset_id=asset_id,
            source_module=source,
            record_type="discovery",
            title=f"API endpoint: {method} {path}",
            data=endpoint,
            confidence=80,
        )

    def normalize_js_analysis(self, asset: str, js_data: dict, source: str = "js_analyzer") -> list[int]:
        """Normalize JavaScript analysis results."""
        record_ids = []
        for secret in js_data.get("secrets", []):
            asset_id = self.graph.add_asset(
                asset_type="secret",
                value=secret.get("value_hash", ""),
                label=secret.get("kind", ""),
                source_module=source,
                confidence=int(secret.get("confidence", 50)),
                metadata=secret,
            )
            record_ids.append(self._create_record(
                asset_id=asset_id,
                source_module=source,
                record_type="finding",
                title=f"Secret detected: {secret.get('kind')}",
                data=secret,
                confidence=int(secret.get("confidence", 50)),
                severity="high",
            ))

        for lib in js_data.get("libraries", []):
            asset_id = self.graph.add_asset(
                asset_type="library",
                value=lib.get("name", ""),
                label=lib.get("version", ""),
                source_module=source,
                confidence=70,
                metadata=lib,
            )
            record_ids.append(self._create_record(
                asset_id=asset_id,
                source_module=source,
                record_type="analysis",
                title=f"Library: {lib.get('name')} {lib.get('version')}",
                data=lib,
                confidence=70,
            ))

        for route in js_data.get("routes", []):
            asset_id = self.graph.add_asset(
                asset_type="route",
                value=route.get("path", ""),
                label=route.get("method", "GET"),
                source_module=source,
                confidence=60,
                metadata=route,
            )
            record_ids.append(self._create_record(
                asset_id=asset_id,
                source_module=source,
                record_type="discovery",
                title=f"Route: {route.get('method')} {route.get('path')}",
                data=route,
                confidence=60,
            ))

        return record_ids

    def normalize_crawl_result(self, asset: str, crawl_data: dict, source: str = "crawler") -> list[int]:
        """Normalize crawl results."""
        record_ids = []
        for page in crawl_data.get("pages", []):
            page_id = self.graph.add_asset(
                asset_type="page",
                value=page.get("url", ""),
                label=page.get("title", ""),
                source_module=source,
                confidence=70,
                metadata=page,
            )
            record_ids.append(self._create_record(
                asset_id=page_id,
                source_module=source,
                record_type="discovery",
                title=f"Page discovered: {page.get('url')}",
                data=page,
                confidence=70,
            ))

        for form in crawl_data.get("forms", []):
            form_id = self.graph.add_asset(
                asset_type="form",
                value=form.get("action", ""),
                label=form.get("method", "GET"),
                source_module=source,
                confidence=60,
                metadata=form,
            )
            record_ids.append(self._create_record(
                asset_id=form_id,
                source_module=source,
                record_type="discovery",
                title=f"Form: {form.get('action')}",
                data=form,
                confidence=60,
            ))
        return record_ids

    def normalize_network_scan(self, asset: str, network_data: dict, source: str = "network") -> list[int]:
        """Normalize network scan results."""
        record_ids = []
        # Add network services as assets
        for service in network_data.get("services", []):
            service_id = self.graph.add_asset(
                asset_type="service",
                value=f"{asset}:{service.get('port', '')}",
                label=service.get("service", "unknown"),
                source_module=source,
                confidence=70,
                metadata=service,
            )
            record_ids.append(self._create_record(
                asset_id=service_id,
                source_module=source,
                record_type="discovery",
                title=f"Service: {service.get('service')} on {asset}:{service.get('port')}",
                data=service,
                confidence=70,
            ))
        
        # Add port observations
        for port in network_data.get("ports", []):
            port_id = self.graph.add_asset(
                asset_type="port",
                value=f"{asset}:{port.get('port', '')}",
                label=f"Port {port.get('port')}",
                source_module=source,
                confidence=60,
                metadata=port,
            )
            record_ids.append(self._create_record(
                asset_id=port_id,
                source_module=source,
                record_type="discovery",
                title=f"Port {port.get('port')} on {asset}",
                data=port,
                confidence=60,
            ))
        return record_ids

    def normalize_security_finding(self, finding: dict, source: str = "security_module") -> int:
        """Normalize a security finding into intelligence records."""
        asset_id = self.graph.add_asset(
            asset_type="finding",
            value=finding.get("title", ""),
            label=finding.get("severity", "low"),
            criticality=self._severity_to_criticality(finding.get("severity", "low")),
            source_module=source,
            confidence=80,
            metadata={
                "finding_type": finding.get("module", ""),
                "evidence": finding.get("evidence", {}),
                "risk": finding.get("risk", {}),
            },
        )
        return self._create_record(
            asset_id=asset_id,
            source_module=source,
            record_type="finding",
            title=finding.get("title", ""),
            data={
                "module": finding.get("module", ""),
                "severity": finding.get("severity", "low"),
                "evidence": finding.get("evidence", {}),
                "risk": finding.get("risk", {}),
            },
            confidence=80,
            severity=finding.get("severity", "low"),
        )

    def _create_record(
        self,
        asset_id: int | None,
        source_module: str,
        record_type: str,
        title: str,
        data: dict,
        confidence: int,
        severity: str = "informational",
        tags: list[str] | None = None,
    ) -> int:
        with self.db.session_factory() as session:
            record = IntelRecord(
                program_id=self.program_id,
                asset_id=asset_id,
                source_module=source_module,
                record_type=record_type,
                title=title,
                description=str(data)[:500],
                data=json.dumps(data),
                confidence=confidence,
                severity=severity,
                tags=json.dumps(tags or []),
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            return record.id

    def _severity_to_criticality(self, severity: str) -> int:
        mapping = {"critical": 100, "high": 80, "medium": 50, "low": 20, "informational": 10}
        return mapping.get(severity.lower(), 10)


@dataclass
class IntelligenceScorer:
    """Multi-factor intelligence scoring engine."""
    db: Database
    program_id: int
    graph: KnowledgeGraph

    def score_asset(self, asset_id: int) -> dict:
        """Calculate comprehensive risk score for an asset."""
        with self.db.session_factory() as session:
            asset = session.query(IntelAsset).filter(IntelAsset.id == asset_id).first()
            if not asset:
                return {"asset_id": asset_id, "total": 0, "factors": {}, "reasons": ["Asset not found"]}

            # Get related intelligence records
            records = session.query(IntelRecord).filter(
                IntelRecord.asset_id == asset_id
            ).all()

            # Get relationships
            relationships = session.query(IntelRelationship).filter(
                (IntelRelationship.src_asset_id == asset_id) |
                (IntelRelationship.dst_asset_id == asset_id)
            ).all()

            # Get findings
            findings = session.query(IntelRecord).filter(
                IntelRecord.asset_id == asset_id,
                IntelRecord.record_type == "finding"
            ).all()

            text = " ".join([r.title + " " + (r.description or "") for r in records]).lower()

            factors = {}
            reasons = []

            # Exposure factor (based on record types and HTTP status)
            exposure = 0
            for r in records:
                if r.record_type == "discovery" and "http" in r.title.lower():
                    exposure += 5
                if r.record_type == "analysis" and "status" in (r.data or "").lower():
                    exposure += 3
            factors["exposure"] = min(25, exposure)
            if exposure > 0:
                reasons.append("network exposure")

            # Technology risk factor
            tech_risk = 0
            tech_assets = [r for r in records if r.record_type == "analysis" and "technology" in r.title.lower()]
            for t in tech_assets:
                tech_risk += 5
            tech_risk = min(30, tech_risk)
            factors["technology_risk"] = tech_risk
            if tech_risk > 0:
                reasons.append("technology exposure")

            # Finding severity factor
            finding_risk = 0
            for f in findings:
                severity_scores = {"critical": 25, "high": 20, "medium": 10, "low": 5, "informational": 1}
                finding_risk += severity_scores.get(f.severity.lower(), 1)
            finding_risk = min(30, finding_risk)
            factors["finding_risk"] = finding_risk
            if finding_risk > 0:
                reasons.append(f"{len(findings)} security findings")

            # Authentication surface
            auth_presence = 0
            for kw in ("login", "auth", "sso", "oauth", "saml", "jwt", "session", "cookie"):
                if kw in text:
                    auth_presence = 15
                    reasons.append("authentication surface")
                    break
            factors["auth_presence"] = auth_presence

            # Sensitivity
            sensitivity = 0
            for kw in ("upload", "admin", "payment", "billing", "user", "account", "profile", "pii", "secret", "key", "token"):
                if kw in text:
                    sensitivity = max(sensitivity, 15)
                    reasons.append(f"sensitive functionality: {kw}")
            factors["sensitivity"] = min(20, sensitivity)

            # Criticality from asset
            factors["criticality"] = min(30, asset.criticality)
            if asset.criticality > 0:
                reasons.append(f"asset criticality: {asset.criticality}")

            # Relationship centrality (how connected is this asset)
            relationship_count = len(relationships)
            relationship_factor = min(15, relationship_count * 2)
            factors["connectivity"] = relationship_factor
            if relationship_factor > 0:
                reasons.append(f"highly connected ({relationship_count} relationships)")

            total = sum(factors.values())
            return {
                "asset_id": asset_id,
                "asset_value": asset.value,
                "asset_type": asset.asset_type,
                "total": min(100, total),
                "factors": factors,
                "reasons": reasons,
            }

    def score_all_assets(self) -> list[dict]:
        """Score all assets in the program."""
        with self.db.session_factory() as session:
            assets = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id
            ).all()
            scores = []
            for asset in assets:
                scores.append(self.score_asset(asset.id))
            return sorted(scores, key=lambda x: x["total"], reverse=True)


@dataclass
class ChangeDetector:
    """Historical comparison and change detection engine."""
    db: Database
    program_id: int
    graph: KnowledgeGraph

    def create_snapshot(self, name: str = "", scan_id: int | None = None, description: str = "") -> int:
        """Create a new intelligence snapshot."""
        with self.db.session_factory() as session:
            asset_count = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id
            ).count()

            rel_count = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id
            ).count()

            finding_count = session.query(IntelRecord).filter(
                IntelRecord.program_id == self.program_id,
                IntelRecord.record_type == "finding"
            ).count()

            # Create data hash for comparison
            import hashlib
            data_parts = [
                str(asset_count), str(rel_count), str(finding_count)
            ]
            data_hash = hashlib.sha256("".join(data_parts).encode()).hexdigest()[:16]

            snapshot = IntelSnapshot(
                program_id=self.program_id,
                scan_id=scan_id,
                name=name or f"Snapshot {_now()}",
                description=description,
                asset_count=asset_count,
                relationship_count=rel_count,
                finding_count=finding_count,
                data_hash=data_hash,
            )
            session.add(snapshot)
            session.commit()
            session.refresh(snapshot)

            # Detect changes if there's a previous snapshot
            prev = session.query(IntelSnapshot).filter(
                IntelSnapshot.program_id == self.program_id,
                IntelSnapshot.id != snapshot.id
            ).order_by(IntelSnapshot.id.desc()).first()

            if prev:
                self._detect_changes(session, snapshot.id, prev.id)

            return snapshot.id

    def _detect_changes(self, session, snapshot_id: int, prev_snapshot_id: int):
        """Detect changes between snapshots."""
        # This is a simplified implementation - in production you'd compare
        # the actual asset/relationship/finding data
        pass

    def get_changes(self, snapshot_id: int | None = None, limit: int = 100) -> list[dict]:
        """Get changes for a snapshot or latest."""
        with self.db.session_factory() as session:
            query = session.query(IntelChange).filter(
                IntelChange.program_id == self.program_id
            )
            if snapshot_id:
                query = query.filter(IntelChange.snapshot_id == snapshot_id)
            changes = query.order_by(IntelChange.id.desc()).limit(limit).all()
            return [
                {
                    "id": c.id,
                    "change_type": c.change_type,
                    "asset_value": c.asset_value,
                    "old_value": c.old_value,
                    "new_value": c.new_value,
                    "severity": c.severity,
                    "metadata": json.loads(c.metadata) if c.metadata else {},
                    "created_at": c.created_at,
                }
                for c in changes
            ]

    def list_snapshots(self) -> list[dict]:
        """List all snapshots for the program."""
        with self.db.session_factory() as session:
            snapshots = session.query(IntelSnapshot).filter(
                IntelSnapshot.program_id == self.program_id
            ).order_by(IntelSnapshot.id.desc()).all()
            return [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "asset_count": s.asset_count,
                    "relationship_count": s.relationship_count,
                    "finding_count": s.finding_count,
                    "data_hash": s.data_hash,
                    "created_at": s.created_at,
                }
                for s in snapshots
            ]


@dataclass
class FindingCorrelator:
    """Finding deduplication, grouping, and correlation."""
    db: Database
    program_id: int
    graph: KnowledgeGraph

    def correlate_finding(self, finding_id: int, finding_data: dict) -> str:
        """Correlate a finding and return correlation group key."""
        # Generate deduplication key based on finding characteristics
        key_parts = [
            finding_data.get("module", ""),
            finding_data.get("title", "")[:50],
            finding_data.get("severity", ""),
        ]
        dedup_key = "|".join(key_parts).lower()

        with self.db.session_factory() as session:
            existing = session.query(FindingCorrelation).filter(
                FindingCorrelation.program_id == self.program_id,
                FindingCorrelation.deduplication_key == dedup_key
            ).first()

            if existing:
                existing.related_finding_ids = json.dumps(
                    list(set(json.loads(existing.related_finding_ids) + [finding_id]))
                )
                existing.updated_at = _now()
                session.commit()
                return existing.correlation_group

            # Create new correlation group
            group = f"group_{uuid.uuid4().hex[:8]}"
            correlation = FindingCorrelation(
                program_id=self.program_id,
                finding_id=finding_id,
                correlation_group=group,
                deduplication_key=dedup_key,
                is_primary=True,
                validation_state="pending",
                confidence=80,
            )
            session.add(correlation)
            session.commit()
            return group

    def get_correlation_groups(self) -> list[dict]:
        """Get all correlation groups."""
        with self.db.session_factory() as session:
            groups = session.query(FindingCorrelation).filter(
                FindingCorrelation.program_id == self.program_id
            ).all()
            group_map = {}
            for g in groups:
                if g.correlation_group not in group_map:
                    group_map[g.correlation_group] = {
                        "group": g.correlation_group,
                        "dedup_key": g.deduplication_key,
                        "findings": [],
                        "validation_state": g.validation_state,
                    }
                group_map[g.correlation_group]["findings"].append(g.finding_id)
            return list(group_map.values())

    def mark_validation(self, finding_id: int, state: str, confidence: int = 80):
        """Mark finding validation state."""
        with self.db.session_factory() as session:
            corr = session.query(FindingCorrelation).filter(
                FindingCorrelation.program_id == self.program_id,
                FindingCorrelation.finding_id == finding_id
            ).first()
            if corr:
                corr.validation_state = state
                corr.confidence = confidence
                corr.updated_at = _now()
                session.commit()


@dataclass
class EvidenceManager:
    """Evidence management and linking."""
    db: Database
    program_id: int

    def add_evidence(
        self,
        evidence_type: str,
        title: str,
        description: str = "",
        content: str = "",
        asset_id: int | None = None,
        finding_id: int | None = None,
        source_module: str = "",
        source_url: str = "",
        tags: list[str] | None = None,
        metadata: dict | None = None,
    ) -> int:
        """Add evidence record."""
        content_hash = ""
        if content:
            import hashlib
            content_hash = hashlib.sha256(content.encode()).hexdigest()

        with self.db.session_factory() as session:
            evidence = EvidenceRecord(
                program_id=self.program_id,
                asset_id=asset_id,
                finding_id=finding_id,
                evidence_type=evidence_type,
                title=title,
                description=description,
                content=content,
                content_hash=content_hash,
                source_module=source_module,
                source_url=source_url,
                tags=json.dumps(tags or []),
                metadata=json.dumps(metadata or {}),
            )
            session.add(evidence)
            session.commit()
            session.refresh(evidence)
            return evidence.id

    def link_evidence_to_reasoning(self, evidence_id: int, reasoning_id: int):
        """Link evidence to reasoning record."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
            if evidence:
                evidence.reasoning_id = reasoning_id
                evidence.updated_at = _now()
                session.commit()

    def get_evidence_for_finding(self, finding_id: int) -> list[dict]:
        """Get all evidence linked to a finding."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.finding_id == finding_id
            ).all()
            return [
                {
                    "id": e.id,
                    "type": e.evidence_type,
                    "title": e.title,
                    "description": e.description,
                    "source_module": e.source_module,
                    "source_url": e.source_url,
                    "tags": json.loads(e.tags) if e.tags else [],
                    "metadata": json.loads(e.metadata) if e.metadata else {},
                    "created_at": e.created_at,
                }
                for e in evidence
            ]

    def get_evidence_for_asset(self, asset_id: int) -> list[dict]:
        """Get all evidence linked to an asset."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.asset_id == asset_id
            ).all()
            return [
                {
                    "id": e.id,
                    "type": e.evidence_type,
                    "title": e.title,
                    "description": e.description,
                    "source_module": e.source_module,
                    "source_url": e.source_url,
                    "tags": json.loads(e.tags) if e.tags else [],
                    "metadata": json.loads(e.metadata) if e.metadata else {},
                    "created_at": e.created_at,
                }
                for e in evidence
            ]


@dataclass
class ReasoningEngine:
    """AI reasoning, hypotheses, and context building."""
    db: Database
    program_id: int
    graph: KnowledgeGraph
    evidence_manager: EvidenceManager

    def create_hypothesis(
        self,
        title: str,
        description: str,
        reasoning: str,
        asset_id: int | None = None,
        confidence: int = 50,
        priority_score: int = 0,
        supporting_evidence_ids: list[int] | None = None,
        related_asset_ids: list[int] | None = None,
        tags: list[str] | None = None,
    ) -> int:
        """Create a reasoning hypothesis."""
        with self.db.session_factory() as session:
            record = ReasoningRecord(
                program_id=self.program_id,
                asset_id=asset_id,
                reasoning_type="hypothesis",
                title=title,
                description=description,
                reasoning=reasoning,
                confidence=confidence,
                priority_score=priority_score,
                supporting_evidence_ids=json.dumps(supporting_evidence_ids or []),
                related_asset_ids=json.dumps(related_asset_ids or []),
                tags=json.dumps(tags or []),
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            return record.id

    def create_prioritization(
        self,
        title: str,
        asset_id: int,
        reasoning: str,
        priority_score: int,
        supporting_evidence_ids: list[int] | None = None,
    ) -> int:
        """Create a prioritization reasoning record."""
        return self.create_hypothesis(
            title=title,
            description=f"Prioritization for asset {asset_id}",
            reasoning=reasoning,
            asset_id=asset_id,
            reasoning_type="prioritization",
            priority_score=priority_score,
            supporting_evidence_ids=supporting_evidence_ids,
        )

    def create_context_summary(
        self,
        title: str,
        asset_id: int,
        reasoning: str,
        related_asset_ids: list[int] | None = None,
    ) -> int:
        """Create an application context understanding record."""
        return self.create_hypothesis(
            title=title,
            description=f"Context summary for asset {asset_id}",
            reasoning=reasoning,
            asset_id=asset_id,
            reasoning_type="context_summary",
            related_asset_ids=related_asset_ids,
        )

    def get_reasoning_for_asset(self, asset_id: int) -> list[dict]:
        """Get all reasoning records for an asset."""
        with self.db.session_factory() as session:
            records = session.query(ReasoningRecord).filter(
                ReasoningRecord.program_id == self.program_id,
                ReasoningRecord.asset_id == asset_id
            ).all()
            return [
                {
                    "id": r.id,
                    "type": r.reasoning_type,
                    "title": r.title,
                    "description": r.description,
                    "reasoning": r.reasoning,
                    "confidence": r.confidence,
                    "priority_score": r.priority_score,
                    "supporting_evidence_ids": json.loads(r.supporting_evidence_ids) if r.supporting_evidence_ids else [],
                    "related_asset_ids": json.loads(r.related_asset_ids) if r.related_asset_ids else [],
                    "tags": json.loads(r.tags) if r.tags else [],
                    "metadata": json.loads(r.metadata) if r.metadata else {},
                    "created_at": r.created_at,
                }
                for r in records
            ]

    def get_prioritized_assets(self, limit: int = 20) -> list[dict]:
        """Get assets prioritized by reasoning."""
        with self.db.session_factory() as session:
            records = session.query(ReasoningRecord).filter(
                ReasoningRecord.program_id == self.program_id,
                ReasoningRecord.reasoning_type == "prioritization"
            ).order_by(ReasoningRecord.priority_score.desc()).limit(limit).all()
            return [
                {
                    "id": r.id,
                    "asset_id": r.asset_id,
                    "title": r.title,
                    "priority_score": r.priority_score,
                    "reasoning": r.reasoning,
                    "created_at": r.created_at,
                }
                for r in records
            ]


@dataclass
class EntityResolver:
    """Normalized entity resolution for URLs, domains, paths, etc."""
    db: Database
    program_id: int

    def resolve_url(self, url: str) -> tuple[str, int | None]:
        """Resolve URL to normalized form and canonical asset."""
        normalized = normalize_url(url)
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == "url",
                EntityResolution.normalized_value == normalized,
            ).first()
            if existing:
                return normalized, existing.canonical_asset_id

            resolution = EntityResolution(
                program_id=self.program_id,
                entity_type="url",
                original_value=url,
                normalized_value=normalized,
            )
            session.add(resolution)
            session.commit()
            return normalized, None

    def resolve_domain(self, domain: str) -> tuple[str, int | None]:
        """Resolve domain to normalized form and canonical asset."""
        normalized = normalize_asset(domain)
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == "domain",
                EntityResolution.normalized_value == normalized,
            ).first()
            if existing:
                return normalized, existing.canonical_asset_id

            resolution = EntityResolution(
                program_id=self.program_id,
                entity_type="domain",
                original_value=domain,
                normalized_value=normalized,
            )
            session.add(resolution)
            session.commit()
            return normalized, None

    def resolve_parameter(self, param: str) -> str:
        """Resolve parameter to normalized form."""
        return normalize_parameter(param)

    def add_alias(self, entity_type: str, normalized_value: str, alias: str):
        """Add alias to existing entity resolution."""
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == entity_type,
                EntityResolution.normalized_value == normalized_value,
            ).first()
            if existing:
                aliases = json.loads(existing.aliases) if existing.aliases else []
                if alias not in aliases:
                    aliases.append(alias)
                    existing.aliases = json.dumps(aliases)
                    existing.updated_at = _now()
                    session.commit()

    def set_canonical_asset(self, entity_type: str, normalized_value: str, asset_id: int):
        """Set canonical asset for entity resolution."""
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == entity_type,
                EntityResolution.normalized_value == normalized_value,
            ).first()
            if existing:
                existing.canonical_asset_id = asset_id
                existing.updated_at = _now()
                session.commit()

    def get_entities(self, entity_type: str | None = None) -> list[dict]:
        """Get all entity resolutions."""
        with self.db.session_factory() as session:
            query = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id
            )
            if entity_type:
                query = query.filter(EntityResolution.entity_type == entity_type)
            resolutions = query.all()
            return [
                {
                    "id": r.id,
                    "entity_type": r.entity_type,
                    "original_value": r.original_value,
                    "normalized_value": r.normalized_value,
                    "canonical_asset_id": r.canonical_asset_id,
                    "aliases": json.loads(r.aliases) if r.aliases else [],
                    "confidence": r.confidence,
                    "created_at": r.created_at,
                    "updated_at": r.updated_at,
                }
                for r in resolutions
            ]

    def resolve_all(self) -> dict:
        """Attempt to resolve all entities to canonical assets."""
        with self.db.session_factory() as session:
            resolutions = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.canonical_asset_id.is_(None)
            ).all()
            resolved = 0
            for r in resolutions:
                # Try to find matching asset
                asset = session.query(IntelAsset).filter(
                    IntelAsset.program_id == self.program_id,
                    IntelAsset.normalized_value == r.normalized_value,
                ).first()
                if asset:
                    r.canonical_asset_id = asset.id
                    r.updated_at = _now()
                    resolved += 1
            session.commit()
            return {"total": len(resolutions), "resolved": resolved}


@dataclass
class ResearchWorkflow:
    """Human researcher workflow support."""
    db: Database
    program_id: int

    def add_note(
        self,
        note_type: str,
        title: str,
        body: str,
        asset_id: int | None = None,
        finding_id: int | None = None,
        user_id: int | None = None,
        tags: list[str] | None = None,
        status: str = "open",
        priority: str = "medium",
    ) -> int:
        """Add a research note."""
        with self.db.session_factory() as session:
            note = IntelResearchNote(
                program_id=self.program_id,
                user_id=user_id,
                asset_id=asset_id,
                finding_id=finding_id,
                note_type=note_type,
                title=title,
                body=body,
                tags=json.dumps(tags or []),
                status=status,
                priority=priority,
            )
            session.add(note)
            session.commit()
            session.refresh(note)
            return note.id

    def get_notes_for_asset(self, asset_id: int) -> list[dict]:
        """Get notes for an asset."""
        with self.db.session_factory() as session:
            notes = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id,
                IntelResearchNote.asset_id == asset_id
            ).all()
            return [
                {
                    "id": n.id,
                    "type": n.note_type,
                    "title": n.title,
                    "body": n.body,
                    "tags": json.loads(n.tags) if n.tags else [],
                    "status": n.status,
                    "priority": n.priority,
                    "created_at": n.created_at,
                    "updated_at": n.updated_at,
                }
                for n in notes
            ]

    def update_note_status(self, note_id: int, status: str):
        """Update note status."""
        with self.db.session_factory() as session:
            note = session.query(IntelResearchNote).filter(
                IntelResearchNote.id == note_id
            ).first()
            if note:
                note.status = status
                note.updated_at = _now()
                session.commit()


@dataclass
class EventSystem:
    """Intelligence event system for correlation triggers."""
    db: Database
    program_id: int

    def emit_event(
        self,
        event_type: str,
        title: str,
        description: str = "",
        asset_id: int | None = None,
        source_module: str = "",
        related_asset_ids: list[int] | None = None,
        evidence: dict | None = None,
        confidence: int = 50,
        possible_impact: str = "",
    ) -> int:
        """Emit an intelligence event."""
        with self.db.session_factory() as session:
            event = IntelEvent(
                program_id=self.program_id,
                asset_id=asset_id,
                event_type=event_type,
                title=title,
                description=description,
                source_module=source_module,
                related_asset_ids=json.dumps(related_asset_ids or []),
                evidence=json.dumps(evidence or {}),
                confidence=confidence,
                possible_impact=possible_impact,
            )
            session.add(event)
            session.commit()
            session.refresh(event)
            return event.id

    def get_unprocessed_events(self, limit: int = 100) -> list[dict]:
        """Get unprocessed events."""
        with self.db.session_factory() as session:
            events = session.query(IntelEvent).filter(
                IntelEvent.program_id == self.program_id,
                IntelEvent.processed == False
            ).order_by(IntelEvent.id).limit(limit).all()
            return [
                {
                    "id": e.id,
                    "event_type": e.event_type,
                    "title": e.title,
                    "description": e.description,
                    "asset_id": e.asset_id,
                    "source_module": e.source_module,
                    "related_asset_ids": json.loads(e.related_asset_ids) if e.related_asset_ids else [],
                    "evidence": json.loads(e.evidence) if e.evidence else {},
                    "confidence": e.confidence,
                    "possible_impact": e.possible_impact,
                    "created_at": e.created_at,
                }
                for e in events
            ]

    def mark_processed(self, event_id: int):
        """Mark event as processed."""
        with self.db.session_factory() as session:
            event = session.query(IntelEvent).filter(
                IntelEvent.id == event_id
            ).first()
            if event:
                event.processed = True
                session.commit()


@dataclass
class PipelineManager:
    """Unified intelligence pipeline state management."""
    db: Database
    program_id: int

    def create_pipeline(self, name: str, stages: list[str]) -> int:
        """Create a new intelligence pipeline."""
        with self.db.session_factory() as session:
            pipeline = IntelPipeline(
                program_id=self.program_id,
                name=name,
                status="pending",
                current_stage="",
                completed_stages=json.dumps([]),
                pending_stages=json.dumps(stages),
                stage_data=json.dumps({}),
            )
            session.add(pipeline)
            session.commit()
            session.refresh(pipeline)
            return pipeline.id

    def start_pipeline(self, pipeline_id: int):
        """Start pipeline execution."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                pipeline.status = "running"
                pipeline.current_stage = json.loads(pipeline.pending_stages)[0] if json.loads(pipeline.pending_stages) else ""
                pipeline.started_at = _now()
                session.commit()

    def advance_stage(self, pipeline_id: int):
        """Advance to next stage."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                completed = json.loads(pipeline.completed_stages)
                pending = json.loads(pipeline.pending_stages)
                if pipeline.current_stage:
                    completed.append(pipeline.current_stage)
                pipeline.completed_stages = json.dumps(completed)
                pipeline.pending_stages = json.dumps(pending[1:] if len(pending) > 1 else [])
                pipeline.current_stage = pending[1] if len(pending) > 1 else ""
                pipeline.updated_at = _now()
                if not pipeline.current_stage:
                    pipeline.status = "completed"
                    pipeline.finished_at = _now()
                session.commit()

    def pause_pipeline(self, pipeline_id: int):
        """Pause pipeline."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                pipeline.status = "paused"
                pipeline.updated_at = _now()
                session.commit()

    def get_pipeline(self, pipeline_id: int) -> dict | None:
        """Get pipeline state."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                return {
                    "id": pipeline.id,
                    "name": pipeline.name,
                    "status": pipeline.status,
                    "current_stage": pipeline.current_stage,
                    "completed_stages": json.loads(pipeline.completed_stages) if pipeline.completed_stages else [],
                    "pending_stages": json.loads(pipeline.pending_stages) if pipeline.pending_stages else [],
                    "stage_data": json.loads(pipeline.stage_data) if pipeline.stage_data else {},
                    "error": pipeline.error,
                    "created_at": pipeline.created_at,
                    "updated_at": pipeline.updated_at,
                    "started_at": pipeline.started_at,
                    "finished_at": pipeline.finished_at,
                }
            return None


@dataclass
class IntelligenceEngine:
    """Main intelligence engine coordinating all components."""
    db: Database
    program_id: int

    # Components initialized lazily
    _graph: KnowledgeGraph | None = field(default=None, init=False)
    _normalizer: ModuleNormalizer | None = field(default=None, init=False)
    _scorer: IntelligenceScorer | None = field(default=None, init=False)
    _change_detector: ChangeDetector | None = field(default=None, init=False)
    _correlator: FindingCorrelator | None = field(default=None, init=False)
    _evidence: EvidenceManager | None = field(default=None, init=False)
    _reasoning: ReasoningEngine | None = field(default=None, init=False)
    _resolver: EntityResolver | None = field(default=None, init=False)
    _research: ResearchWorkflow | None = field(default=None, init=False)
    _events: EventSystem | None = field(default=None, init=False)
    _pipeline: PipelineManager | None = field(default=None, init=False)

    @property
    def graph(self) -> KnowledgeGraph:
        if self._graph is None:
            self._graph = KnowledgeGraph(self.db, self.program_id)
        return self._graph

    @property
    def normalizer(self) -> ModuleNormalizer:
        if self._normalizer is None:
            self._normalizer = ModuleNormalizer(self.db, self.program_id, self.graph)
        return self._normalizer

    @property
    def scorer(self) -> IntelligenceScorer:
        if self._scorer is None:
            self._scorer = IntelligenceScorer(self.db, self.program_id, self.graph)
        return self._scorer

    @property
    def change_detector(self) -> ChangeDetector:
        if self._change_detector is None:
            self._change_detector = ChangeDetector(self.db, self.program_id, self.graph)
        return self._change_detector

    @property
    def correlator(self) -> FindingCorrelator:
        if self._correlator is None:
            self._correlator = FindingCorrelator(self.db, self.program_id, self.graph)
        return self._correlator

    @property
    def evidence(self) -> EvidenceManager:
        if self._evidence is None:
            self._evidence = EvidenceManager(self.db, self.program_id)
        return self._evidence

    @property
    def reasoning(self) -> ReasoningEngine:
        if self._reasoning is None:
            self._reasoning = ReasoningEngine(self.db, self.program_id, self.graph, self.evidence)
        return self._reasoning

    @property
    def resolver(self) -> EntityResolver:
        if self._resolver is None:
            self._resolver = EntityResolver(self.db, self.program_id)
        return self._resolver

    @property
    def research(self) -> ResearchWorkflow:
        if self._research is None:
            self._research = ResearchWorkflow(self.db, self.program_id)
        return self._research

    @property
    def events(self) -> EventSystem:
        if self._events is None:
            self._events = EventSystem(self.db, self.program_id)
        return self._events

    @property
    def pipeline(self) -> PipelineManager:
        if self._pipeline is None:
            self._pipeline = PipelineManager(self.db, self.program_id)
        return self._pipeline

    def ingest_module_output(self, module: str, output: ModuleOutput) -> dict:
        """Ingest output from a security module into intelligence layer."""
        record_ids = []
        for finding in output.findings:
            record_id = self.normalizer.normalize_security_finding(finding, source=module)
            record_ids.append(record_id)

            # Correlate finding
            group = self.correlator.correlate_finding(record_id, {
                "module": finding.get("module", ""),
                "title": finding.get("title", ""),
                "severity": finding.get("severity", "low"),
            })

            # Emit event
            self.events.emit_event(
                event_type="finding_created",
                title=f"Finding from {module}: {finding.get('title', '')}",
                description=finding.get("title", ""),
                source_module=module,
                evidence=finding.get("evidence", {}),
                confidence=80,
                possible_impact=finding.get("risk", {}).get("description", "") if isinstance(finding.get("risk"), dict) else "",
            )

        return {
            "module": module,
            "records_created": len(record_ids),
            "finding_groups": len(set(record_ids)),
        }

    def get_intelligence_summary(self) -> dict:
        """Get comprehensive intelligence summary."""
        scores = self.scorer.score_all_assets()
        top_assets = scores[:10] if scores else []

        return {
            "program_id": self.program_id,
            "generated_at": _now(),
            "top_risk_assets": top_assets,
            "total_assets": len(scores),
            "snapshots": self.change_detector.list_snapshots(),
            "correlation_groups": self.correlator.get_correlation_groups(),
            "unprocessed_events": self.events.get_unprocessed_events(10),
        }

    def export(self, format: str = "json") -> dict:
        """Export intelligence data in specified format."""
        return self.graph.export(format)