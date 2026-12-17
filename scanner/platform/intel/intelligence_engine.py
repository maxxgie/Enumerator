"""Enhanced Intelligence Engine with Knowledge Graph, Correlation, and Reasoning."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Callable

from ...core.db import (
    Database,
    EntityResolution,
    EvidenceRecord,
    FindingCorrelation,
    IntelAsset,
    IntelChange,
    IntelEvent,
    IntelPipeline,
    IntelRecord,
    IntelRelationship,
    IntelResearchNote,
    IntelSnapshot,
    ReasoningRecord,
)
from ...core.hostname import valid_hostname
from ...security.engine import ModuleOutput


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _load_meta(obj) -> dict:
    """Read a model JSON-metadata column (``extra_data``, or legacy ``meta``).

    Intel models renamed their ``metadata`` attribute to ``extra_data``
    (SQLAlchemy reserves ``metadata`` for its MetaData object), so reading
    ``obj.metadata`` yields a MetaData instance, not the stored JSON.
    """
    raw = getattr(obj, "extra_data", None)
    if raw is None:
        raw = getattr(obj, "meta", None)
    if not raw:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    try:
        val = json.loads(raw)
    except Exception:
        return {}
    return val if isinstance(val, dict) else {}


def _store_meta(obj, data: dict) -> None:
    """Write a model JSON-metadata column (``extra_data``, or legacy ``meta``)."""
    text = json.dumps(data or {}, default=str)
    if hasattr(obj, "extra_data"):
        obj.extra_data = text
    elif hasattr(obj, "meta"):
        obj.meta = text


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


def normalize_technology(name: str, version: str = "") -> str:
    """Normalize technology name with optional version."""
    base = (name or "").strip().lower()
    if version:
        ver = version.strip().lower()
        return f"{base}@{ver}"
    return base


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
                _store_meta(existing, {**_load_meta(existing), **(metadata or {})})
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
                extra_data=json.dumps(metadata or {}),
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
                _store_meta(existing, {**_load_meta(existing), **(metadata or {})})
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
                extra_data=json.dumps(metadata or {}),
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
            adj: dict[int, list[tuple[int, IntelRelationship]]] = {}
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id
            ).all()
            for rel in rels:
                adj.setdefault(rel.src_asset_id, []).append((rel.dst_asset_id, rel))
                adj.setdefault(rel.dst_asset_id, []).append((rel.src_asset_id, rel))

            paths: list[list[dict]] = []
            queue: list[tuple[int, list[int], list[dict]]] = [(src_asset_id, [src_asset_id], [])]

            while queue and len(paths) < 10:
                current, path, edges = queue.pop(0)
                if len(path) > max_depth:
                    continue
                if current == dst_asset_id:
                    paths.append(edges)
                    continue
                for neighbor, rel in adj.get(current, []):
                    if neighbor not in path:
                        queue.append((neighbor, [*path, neighbor], [*edges, {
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
                    "metadata": _load_meta(a),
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
                    "metadata": _load_meta(asset),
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

    def search_assets(self, query: str, asset_type: str | None = None, 
                      min_criticality: int = 0, min_confidence: int = 0,
                      limit: int = 100) -> list[dict]:
        """Search assets by query string matching value, label, or description."""
        with self.db.session_factory() as session:
            q = session.query(IntelAsset).filter(IntelAsset.program_id == self.program_id)
            
            if asset_type:
                q = q.filter(IntelAsset.asset_type == asset_type)
            if min_criticality > 0:
                q = q.filter(IntelAsset.criticality >= min_criticality)
            if min_confidence > 0:
                q = q.filter(IntelAsset.confidence >= min_confidence)
            
            # Text search across value, label, description
            if query:
                search_term = f"%{query.lower()}%"
                q = q.filter(
                    (IntelAsset.value.ilike(search_term)) |
                    (IntelAsset.label.ilike(search_term)) |
                    (IntelAsset.description.ilike(search_term))
                )
            
            assets = q.order_by(IntelAsset.criticality.desc(), IntelAsset.confidence.desc()).limit(limit).all()
            
            return [
                {
                    "id": a.id,
                    "type": a.asset_type,
                    "value": a.value,
                    "label": a.label,
                    "description": a.description,
                    "criticality": a.criticality,
                    "confidence": a.confidence,
                    "source_module": a.source_module,
                    "metadata": _load_meta(a),
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                }
                for a in assets
            ]

    def filter_assets(self, asset_types: list[str] | None = None,
                      criticality_range: tuple[int, int] | None = None,
                      confidence_range: tuple[int, int] | None = None,
                      source_modules: list[str] | None = None,
                      has_relationships: bool | None = None,
                      limit: int = 100) -> list[dict]:
        """Filter assets by multiple criteria."""
        with self.db.session_factory() as session:
            q = session.query(IntelAsset).filter(IntelAsset.program_id == self.program_id)
            
            if asset_types:
                q = q.filter(IntelAsset.asset_type.in_(asset_types))
            if criticality_range:
                q = q.filter(IntelAsset.criticality >= criticality_range[0])
                if criticality_range[1] is not None:
                    q = q.filter(IntelAsset.criticality <= criticality_range[1])
            if confidence_range:
                q = q.filter(IntelAsset.confidence >= confidence_range[0])
                if confidence_range[1] is not None:
                    q = q.filter(IntelAsset.confidence <= confidence_range[1])
            if source_modules:
                q = q.filter(IntelAsset.source_module.in_(source_modules))
            
            if has_relationships is not None:
                # Subquery to find assets with/without relationships
                subq = session.query(IntelRelationship.src_asset_id).filter(
                    IntelRelationship.program_id == self.program_id
                ).union(
                    session.query(IntelRelationship.dst_asset_id).filter(
                        IntelRelationship.program_id == self.program_id
                    )
                ).subquery()
                
                if has_relationships:
                    q = q.filter(IntelAsset.id.in_(session.query(subq.c.src_asset_id)))
                else:
                    q = q.filter(~IntelAsset.id.in_(session.query(subq.c.src_asset_id)))
            
            assets = q.order_by(IntelAsset.criticality.desc(), IntelAsset.confidence.desc()).limit(limit).all()
            
            return [
                {
                    "id": a.id,
                    "type": a.asset_type,
                    "value": a.value,
                    "label": a.label,
                    "description": a.description,
                    "criticality": a.criticality,
                    "confidence": a.confidence,
                    "source_module": a.source_module,
                    "metadata": _load_meta(a),
                    "first_seen": a.first_seen,
                    "last_seen": a.last_seen,
                }
                for a in assets
            ]

    def expand_connected_components(self, seed_asset_ids: list[int], 
                                     max_depth: int = 2,
                                     relationship_types: list[str] | None = None,
                                     min_confidence: int = 0) -> dict[str, Any]:
        """Expand from seed assets to find connected components."""
        visited = set()
        nodes = {}
        edges = []
        
        def traverse(current_ids: set[int], current_depth: int):
            if current_depth > max_depth:
                return
            
            new_ids = set()
            with self.db.session_factory() as session:
                # Get assets
                assets = session.query(IntelAsset).filter(IntelAsset.id.in_(current_ids)).all()
                for asset in assets:
                    if asset.id not in visited:
                        visited.add(asset.id)
                        nodes[asset.id] = {
                            "id": asset.id,
                            "type": asset.asset_type,
                            "value": asset.value,
                            "label": asset.label,
                            "criticality": asset.criticality,
                            "confidence": asset.confidence,
                            "source_module": asset.source_module,
                            "metadata": _load_meta(asset),
                            "depth": current_depth,
                        }
                
                # Get relationships
                rel_query = session.query(IntelRelationship).filter(
                    IntelRelationship.program_id == self.program_id,
                    IntelRelationship.confidence >= min_confidence,
                    (IntelRelationship.src_asset_id.in_(current_ids)) |
                    (IntelRelationship.dst_asset_id.in_(current_ids))
                )
                
                if relationship_types:
                    rel_query = rel_query.filter(IntelRelationship.relationship_type.in_(relationship_types))
                
                rels = rel_query.all()
                
                for rel in rels:
                    edges.append({
                        "source": rel.src_asset_id,
                        "target": rel.dst_asset_id,
                        "relation": rel.relationship_type,
                        "confidence": rel.confidence,
                        "evidence": json.loads(rel.evidence) if rel.evidence else {},
                        "metadata": _load_meta(rel),
                    })
                    other_id = rel.dst_asset_id if rel.src_asset_id in current_ids else rel.src_asset_id
                    if other_id not in visited:
                        new_ids.add(other_id)
            
            if new_ids and current_depth < max_depth:
                traverse(new_ids, current_depth + 1)
        
        traverse(set(seed_asset_ids), 0)
        
        return {"nodes": list(nodes.values()), "edges": edges}

    def get_relationship_evidence(self, src_asset_id: int, dst_asset_id: int, 
                                   relationship_type: str | None = None) -> list[dict]:
        """Get evidence for relationships between two assets."""
        with self.db.session_factory() as session:
            q = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id,
                IntelRelationship.src_asset_id == src_asset_id,
                IntelRelationship.dst_asset_id == dst_asset_id,
            )
            if relationship_type:
                q = q.filter(IntelRelationship.relationship_type == relationship_type)
            
            rels = q.all()
            
            return [
                {
                    "id": r.id,
                    "relationship_type": r.relationship_type,
                    "confidence": r.confidence,
                    "evidence": json.loads(r.evidence) if r.evidence else {},
                    "metadata": _load_meta(r),
                    "source_module": r.source_module,
                    "created_at": r.created_at,
                    "updated_at": r.updated_at,
                }
                for r in rels
            ]

    def get_asset_with_evidence(self, asset_id: int) -> dict | None:
        """Get asset with all its relationships and evidence."""
        with self.db.session_factory() as session:
            asset = session.query(IntelAsset).filter(IntelAsset.id == asset_id).first()
            if not asset:
                return None
            
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id,
                (IntelRelationship.src_asset_id == asset_id) |
                (IntelRelationship.dst_asset_id == asset_id)
            ).all()
            
            relationships = []
            for rel in rels:
                other_id = rel.dst_asset_id if rel.src_asset_id == asset_id else rel.src_asset_id
                other = session.query(IntelAsset).filter(IntelAsset.id == other_id).first()
                relationships.append({
                    "id": rel.id,
                    "relationship_type": rel.relationship_type,
                    "direction": "outgoing" if rel.src_asset_id == asset_id else "incoming",
                    "confidence": rel.confidence,
                    "evidence": json.loads(rel.evidence) if rel.evidence else {},
                    "metadata": _load_meta(rel),
                    "source_module": rel.source_module,
                    "connected_asset": {
                        "id": other.id if other else other_id,
                        "type": other.asset_type if other else None,
                        "value": other.value if other else None,
                        "label": other.label if other else None,
                    } if other else {"id": other_id},
                    "created_at": rel.created_at,
                    "updated_at": rel.updated_at,
                })
            
            return {
                "id": asset.id,
                "type": asset.asset_type,
                "value": asset.value,
                "label": asset.label,
                "description": asset.description,
                "criticality": asset.criticality,
                "confidence": asset.confidence,
                "source_module": asset.source_module,
                "metadata": _load_meta(asset),
                "first_seen": asset.first_seen,
                "last_seen": asset.last_seen,
                "relationships": relationships,
            }


@dataclass
class SecurityKnowledgeBase:
    """Security knowledge base for technology information, vulnerabilities, and assessment guidance."""
    
    # Technology vulnerability database (simplified - in production would use NVD/CVE feeds)
    TECH_VULNERABILITIES: dict[str, list[dict]] = field(default_factory=lambda: {
        "nginx": [
            {"cve": "CVE-2021-23017", "version_range": "< 1.20.1", "severity": "high", "description": "1-byte memory overwrite"},
            {"cve": "CVE-2022-41741", "version_range": "< 1.22.1", "severity": "high", "description": "MP4 module heap buffer overflow"},
            {"cve": "CVE-2023-44487", "version_range": "< 1.25.2", "severity": "critical", "description": "HTTP/2 Rapid Reset"},
        ],
        "apache": [
            {"cve": "CVE-2021-41773", "version_range": "2.4.49-2.4.50", "severity": "critical", "description": "Path traversal"},
            {"cve": "CVE-2022-31813", "version_range": "< 2.4.54", "severity": "high", "description": "Mod_proxy read request smuggling"},
        ],
        "react": [
            {"cve": "CVE-2020-19000", "version_range": "< 16.13.1", "severity": "medium", "description": "XSS in server-side rendering"},
        ],
        "jquery": [
            {"cve": "CVE-2020-11022", "version_range": "< 3.5.0", "severity": "medium", "description": "XSS in jQuery HTML parser"},
            {"cve": "CVE-2021-16142", "version_range": "< 3.6.0", "severity": "low", "description": "Prototype pollution"},
        ],
        "spring": [
            {"cve": "CVE-2022-22965", "version_range": "5.3.0-5.3.17", "severity": "critical", "description": "Spring4Shell RCE"},
        ],
        "log4j": [
            {"cve": "CVE-2021-44228", "version_range": "2.0-2.14.1", "severity": "critical", "description": "Log4Shell RCE"},
        ],
        "docker": [
            {"cve": "CVE-2021-41091", "version_range": "< 20.10.9", "severity": "high", "description": "Container root access via symlink"},
        ],
        "kubernetes": [
            {"cve": "CVE-2021-25741", "version_range": "< 1.22.0", "severity": "high", "description": "Credential leakage in CSI driver"},
        ],
        "redis": [
            {"cve": "CVE-2022-0543", "version_range": "< 7.0.0", "severity": "critical", "description": "Lua sandbox escape RCE"},
        ],
        "elasticsearch": [
            {"cve": "CVE-2021-22124", "version_range": "< 7.16.2", "severity": "high", "description": "RCE via script engine"},
        ],
    })
    
    # Security concept definitions
    SECURITY_CONCEPTS: dict[str, dict] = field(default_factory=lambda: {
        "authentication": {
            "description": "Verifying identity of users/services",
            "types": ["password", "mfa", "oauth", "oidc", "saml", "jwt", "api_key", "certificate"],
            "common_issues": ["weak_passwords", "missing_mfa", "token_replay", "session_fixation"],
        },
        "authorization": {
            "description": "Determining access rights after authentication",
            "types": ["rbac", "abac", "acl", "policy_based"],
            "common_issues": ["bola", "idor", "privilege_escalation", "missing_authz_checks"],
        },
        "encryption": {
            "description": "Protecting data confidentiality and integrity",
            "types": ["tls_1_2", "tls_1_3", "aes_256", "rsa_2048", "ecdsa_p256"],
            "common_issues": ["weak_ciphers", "expired_certs", "self_signed_certs", "mixed_content"],
        },
        "input_validation": {
            "description": "Ensuring input meets expected format and constraints",
            "types": ["allowlist", "denylist", "sanitization", "encoding"],
            "common_issues": ["sql_injection", "xss", "command_injection", "path_traversal", "xxe", "ssrf"],
        },
        "session_management": {
            "description": "Managing user session lifecycle securely",
            "common_issues": ["session_fixation", "session_hijacking", "insecure_cookies", "missing_timeout"],
        },
        "logging_monitoring": {
            "description": "Tracking security-relevant events",
            "common_issues": ["insufficient_logging", "pii_in_logs", "missing_alerting", "log_injection"],
        },
    })
    
    # Application architecture patterns
    APPLICATION_PATTERNS: dict[str, dict] = field(default_factory=lambda: {
        "microservices": {
            "description": "Distributed services communicating via APIs",
            "security_concerns": ["service_mesh", "api_gateway", "distributed_tracing", "inter_service_auth"],
            "common_technologies": ["kubernetes", "docker", "istio", "linkerd", "consul"],
        },
        "serverless": {
            "description": "Function-as-a-Service event-driven architecture",
            "security_concerns": ["cold_start", "iam_roles", "event_injection", "dependency_confusion"],
            "common_technologies": ["aws_lambda", "azure_functions", "gcp_cloud_functions"],
        },
        "spa": {
            "description": "Single Page Application with client-side rendering",
            "security_concerns": ["xss", "csp", "token_storage", "api_security"],
            "common_technologies": ["react", "vue", "angular", "svelte"],
        },
        "api_gateway": {
            "description": "Centralized API entry point with routing/auth/rate-limiting",
            "security_concerns": ["auth_bypass", "rate_limit_bypass", "request_smuggling"],
            "common_technologies": ["kong", "apigee", "aws_api_gateway", "traefik", "nginx"],
        },
        "graphql": {
            "description": "Query language for APIs with flexible data fetching",
            "security_concerns": ["query_depth", "batching_attacks", "introspection", "authorization"],
            "common_technologies": ["apollo", "graphql_go", "graphene", "hot_chocolate"],
        },
        "traditional_web": {
            "description": "Server-rendered multi-page applications",
            "security_concerns": ["csrf", "session_management", "template_injection", "file_upload"],
            "common_technologies": ["django", "rails", "laravel", "spring_mvc", "asp_net"],
        },
    })
    
    # Common configuration issues by technology
    CONFIG_ISSUES: dict[str, list[dict]] = field(default_factory=lambda: {
        "nginx": [
            {"issue": "server_tokens on", "risk": "information_disclosure", "severity": "low", "fix": "server_tokens off;"},
            {"issue": "missing security headers", "risk": "xss,clickjacking", "severity": "medium", "fix": "add_header X-Frame-Options DENY; add_header X-Content-Type-Options nosniff;"},
            {"issue": "ssl_protocols includes TLSv1 TLSv1.1", "risk": "weak_crypto", "severity": "medium", "fix": "ssl_protocols TLSv1.2 TLSv1.3;"},
        ],
        "apache": [
            {"issue": "ServerTokens Full", "risk": "information_disclosure", "severity": "low", "fix": "ServerTokens Prod"},
            {"issue": "TraceEnable On", "risk": "xst", "severity": "low", "fix": "TraceEnable Off"},
            {"issue": "missing mod_security", "risk": "waf_bypass", "severity": "medium", "fix": "Enable ModSecurity"},
        ],
        "kubernetes": [
            {"issue": "default service account mounted", "risk": "privilege_escalation", "severity": "high", "fix": "automountServiceAccountToken: false"},
            {"issue": "privileged containers allowed", "risk": "container_escape", "severity": "critical", "fix": "PodSecurityPolicy/AdmissionController"},
            {"issue": "network policies missing", "risk": "lateral_movement", "severity": "high", "fix": "Apply NetworkPolicy resources"},
            {"issue": "secrets in environment variables", "risk": "credential_exposure", "severity": "high", "fix": "Use mounted secret volumes"},
        ],
        "docker": [
            {"issue": "running as root", "risk": "container_escape", "severity": "high", "fix": "USER nonroot in Dockerfile"},
            {"issue": "exposed docker socket", "risk": "host_compromise", "severity": "critical", "fix": "Don't mount /var/run/docker.sock"},
            {"issue": "latest tag used", "risk": "supply_chain", "severity": "medium", "fix": "Pin specific image digests"},
        ],
        "aws": [
            {"issue": "public S3 buckets", "risk": "data_exposure", "severity": "critical", "fix": "Block public access"},
            {"issue": "open security groups", "risk": "unauthorized_access", "severity": "high", "fix": "Restrict to required CIDRs"},
            {"issue": "IMDSv1 enabled", "risk": "ssrf", "severity": "high", "fix": "Require IMDSv2"},
        ],
        "database": [
            {"issue": "default credentials", "risk": "unauthorized_access", "severity": "critical", "fix": "Change default passwords"},
            {"issue": "publicly accessible", "risk": "data_exposure", "severity": "critical", "fix": "Disable public access"},
            {"issue": "encryption at rest disabled", "risk": "data_exposure", "severity": "high", "fix": "Enable encryption"},
        ],
    })
    
    # Assessment guidance by asset type
    ASSESSMENT_GUIDANCE: dict[str, dict] = field(default_factory=lambda: {
        "subdomain": {
            "checks": ["dns_takeover", "ssl_certificate", "http_security_headers", "technology_fingerprint", "content_analysis"],
            "risk_factors": ["wildcard_dns", "cname_to_third_party", "staging_environment", "forgotten_asset"],
        },
        "endpoint": {
            "checks": ["authentication", "authorization", "input_validation", "rate_limiting", "error_handling", "pii_exposure"],
            "risk_factors": ["no_auth", "weak_auth", "excessive_data", "debug_endpoint", "admin_functionality"],
        },
        "technology": {
            "checks": ["version_disclosure", "known_vulnerabilities", "configuration", "exposed_admin", "default_credentials"],
            "risk_factors": ["outdated_version", "eol_version", "misconfiguration", "exposed_management"],
        },
        "domain": {
            "checks": ["spf_dkim_dmarc", "subdomain_enumeration", "certificate_transparency", "whois_privacy"],
            "risk_factors": ["missing_dmarc", "subdomain_takeover", "expired_certificate", "typosquatting"],
        },
        "cloud_resource": {
            "checks": ["iam_policies", "encryption", "logging", "network_access", "backup", "compliance"],
            "risk_factors": ["overpermissive_roles", "public_access", "unencrypted", "missing_logs"],
        },
        "api": {
            "checks": ["schema_validation", "auth_mechanism", "rate_limiting", "versioning", "documentation", "deprecation"],
            "risk_factors": ["no_schema", "broken_auth", "excessive_permissions", "v1_deprecated"],
        },
    })
    
    # Risk indicators for quick assessment
    RISK_INDICATORS: dict[str, list[str]] = field(default_factory=lambda: {
        "critical": [
            "public_cloud_storage", "default_credentials", "unpatched_rce", "exposed_database",
            "admin_interface_public", "git_exposed", "backup_exposed", "container_escape",
            "privilege_escalation_path", "supply_chain_compromise",
        ],
        "high": [
            "outdated_software", "missing_authentication", "broken_access_control", "sensitive_data_exposure",
            "insecure_deserialization", "xml_external_entities", "security_misconfiguration",
            "cross_site_scripting", "sql_injection", "server_side_request_forgery",
        ],
        "medium": [
            "information_disclosure", "weak_cryptography", "missing_security_headers", "open_redirect",
            "clickjacking", "csrf", "insufficient_logging", "weak_password_policy",
        ],
        "low": [
            "server_version_disclosure", "missing_hsts", "cookie_flags", "content_security_policy",
            "referrer_policy", "permissions_policy", "x_frame_options",
        ],
    })
    
    def get_tech_vulnerabilities(self, technology: str, version: str = "") -> list[dict]:
        """Get known vulnerabilities for a technology."""
        tech_key = technology.lower().replace(" ", "-")
        vulns = self.TECH_VULNERABILITIES.get(tech_key, [])
        
        if version:
            # Filter by version if provided (simplified version matching)
            filtered = []
            for v in vulns:
                vr = v.get("version_range", "")
                if self._version_matches(version, vr):
                    filtered.append(v)
            return filtered
        return vulns
    
    def _version_matches(self, version: str, version_range: str) -> bool:
        """Simple version range matching (simplified for demo)."""
        try:
            if version_range.startswith("< "):
                return version < version_range[2:]
            elif version_range.startswith("> "):
                return version > version_range[2:]
            elif version_range.startswith("<= "):
                return version <= version_range[3:]
            elif version_range.startswith(">= "):
                return version >= version_range[3:]
            elif "-" in version_range and not version_range.startswith("CVE"):
                parts = version_range.split("-")
                return parts[0] <= version <= parts[1]
        except Exception:
            pass
        return False
    
    def get_security_concept(self, concept: str) -> dict | None:
        """Get security concept details."""
        return self.SECURITY_CONCEPTS.get(concept.lower())
    
    def get_application_pattern(self, pattern: str) -> dict | None:
        """Get application architecture pattern details."""
        return self.APPLICATION_PATTERNS.get(pattern.lower())
    
    def get_config_issues(self, technology: str) -> list[dict]:
        """Get common configuration issues for a technology."""
        return self.CONFIG_ISSUES.get(technology.lower(), [])
    
    def get_assessment_guidance(self, asset_type: str) -> dict | None:
        """Get assessment guidance for an asset type."""
        return self.ASSESSMENT_GUIDANCE.get(asset_type.lower())
    
    def get_risk_indicators(self, severity: str | None = None) -> dict[str, list[str]]:
        """Get risk indicators, optionally filtered by severity."""
        if severity:
            return {severity: self.RISK_INDICATORS.get(severity, [])}
        return self.RISK_INDICATORS
    
    def assess_technology_risk(self, technology: str, version: str = "") -> dict:
        """Assess risk for a specific technology/version."""
        vulns = self.get_tech_vulnerabilities(technology, version)
        config_issues = self.get_config_issues(technology)
        
        max_severity = "info"
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        
        for v in vulns:
            if severity_order.get(v.get("severity", "info"), 0) > severity_order[max_severity]:
                max_severity = v.get("severity", "info")
        
        for c in config_issues:
            if severity_order.get(c.get("severity", "info"), 0) > severity_order[max_severity]:
                max_severity = c.get("severity", "info")
        
        return {
            "technology": technology,
            "version": version,
            "max_severity": max_severity,
            "vulnerabilities": vulns,
            "config_issues": config_issues,
            "vulnerability_count": len(vulns),
            "config_issue_count": len(config_issues),
        }
    
    def assess_asset_risk(self, asset_type: str, asset_value: str, metadata: dict | None = None) -> dict:
        """Assess risk for an asset based on type and metadata."""
        guidance = self.get_assessment_guidance(asset_type)
        risk_factors = guidance.get("risk_factors", []) if guidance else []
        
        detected_risks = []
        metadata = metadata or {}
        
        # Check for risk factors based on metadata
        if asset_type == "subdomain":
            if metadata.get("wildcard_dns"):
                detected_risks.append("wildcard_dns")
            if metadata.get("cname_target") and "third_party" in str(metadata.get("cname_target", "")):
                detected_risks.append("cname_to_third_party")
            if "staging" in asset_value.lower() or "dev" in asset_value.lower() or "test" in asset_value.lower():
                detected_risks.append("staging_environment")
        
        elif asset_type == "technology":
            version = metadata.get("version", "")
            tech_risk = self.assess_technology_risk(asset_value, version)
            detected_risks.append(f"{tech_risk['max_severity']}_vulnerabilities")
            if tech_risk["config_issues"]:
                detected_risks.append("misconfiguration")
        
        elif asset_type == "endpoint":
            if not metadata.get("auth_required"):
                detected_risks.append("no_auth")
            if metadata.get("excessive_data"):
                detected_risks.append("excessive_data")
            if metadata.get("debug"):
                detected_risks.append("debug_endpoint")
        
        # Determine overall risk level
        risk_level = "info"
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        
        for risk in detected_risks:
            for severity, indicators in self.RISK_INDICATORS.items():
                if any(risk in ind or ind in risk for ind in indicators):
                    if severity_order[severity] > severity_order[risk_level]:
                        risk_level = severity
        
        return {
            "asset_type": asset_type,
            "asset_value": asset_value,
            "risk_level": risk_level,
            "detected_risks": detected_risks,
            "risk_factors": risk_factors,
            "checks": guidance.get("checks", []) if guidance else [],
        }
    
    def search(self, query: str) -> dict:
        """Search knowledge base for relevant information."""
        query_lower = query.lower()
        results: dict[str, list] = {
            "technologies": [],
            "concepts": [],
            "patterns": [],
            "config_issues": [],
            "risk_indicators": [],
        }
        
        # Search technologies
        for tech, vulns in self.TECH_VULNERABILITIES.items():
            if query_lower in tech:
                results["technologies"].append({"name": tech, "vulnerabilities": vulns[:3]})
        
        # Search concepts
        for concept, data in self.SECURITY_CONCEPTS.items():
            if query_lower in concept or query_lower in data["description"].lower():
                results["concepts"].append({"name": concept, **data})
        
        # Search patterns
        for pattern, data in self.APPLICATION_PATTERNS.items():
            if query_lower in pattern or query_lower in data["description"].lower():
                results["patterns"].append({"name": pattern, **data})
        
        # Search config issues
        for tech, issues in self.CONFIG_ISSUES.items():
            if query_lower in tech:
                results["config_issues"].extend([{"technology": tech, **i} for i in issues])
        
        # Search risk indicators
        for severity, indicators in self.RISK_INDICATORS.items():
            for ind in indicators:
                if query_lower in ind.lower():
                    results["risk_indicators"].append({"severity": severity, "indicator": ind})
        
        return results


@dataclass
class ModuleNormalizer:
    """Normalizes module outputs into intelligence records."""
    db: Database
    program_id: int
    graph: KnowledgeGraph

    def normalize_dns_discovery(self, asset: str, results: list[dict], source: str = "dns") -> list[int]:
        """Normalize DNS discovery results into assets and relationships."""
        record_ids = []
        if isinstance(results, int) or not isinstance(results, (list, tuple)):
            return record_ids
        for r in results:
            if not isinstance(r, dict):
                continue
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

            chain = r.get("cname_chain", [])
            if isinstance(chain, (list, tuple)):
                for c in chain:
                    self.graph.relate_by_value("subdomain", host, "domain", c, "cname", 90, source_module=source)
            if r.get("final_target"):
                self.graph.relate_by_value("subdomain", host, "domain", r["final_target"], "resolves_to", 80, source_module=source)
            if r.get("matched_service"):
                self.graph.relate_by_value("subdomain", host, "technology", r["matched_service"], "hosted_by", 70, source_module=source)
        return record_ids

    def normalize_http_response(self, asset: str, response: dict, source: str = "http") -> int:
        """Normalize HTTP response into intelligence records."""
        if not isinstance(response, dict) or not response:
            return 0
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
        if not isinstance(tech, dict) or not tech.get("name"):
            return 0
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
        if not isinstance(endpoint, dict) or not endpoint.get("path"):
            return 0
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
        if not isinstance(js_data, dict):
            return record_ids

        def _rows(key: str) -> list:
            rows = js_data.get(key, [])
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, (list, tuple)) else []

        for secret in _rows("secrets"):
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

        for lib in _rows("libraries"):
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

        for route in _rows("routes"):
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
        """Normalize crawl results.

        ``crawl_data["pages"]``/``["forms"]`` must be row lists; legacy
        callers passed integer crawl stats, which crashed iteration.
        """
        record_ids = []
        pages = crawl_data.get("pages", []) if isinstance(crawl_data, dict) else []
        if isinstance(pages, int) or not isinstance(pages, (list, tuple)):
            pages = []
        for page in pages:
            if not isinstance(page, dict) or not page.get("url"):
                continue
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

        forms = crawl_data.get("forms", []) if isinstance(crawl_data, dict) else []
        if isinstance(forms, int) or not isinstance(forms, (list, tuple)):
            forms = []
        for form in forms:
            if not isinstance(form, dict):
                continue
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
        if not isinstance(network_data, dict):
            return record_ids

        def _rows(key: str) -> list:
            rows = network_data.get(key, [])
            return [r for r in rows if isinstance(r, dict)] if isinstance(rows, (list, tuple)) else []

        # Add network services as assets
        for service in _rows("services"):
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
            self.graph.relate_by_value(
                "host", asset, "service",
                f"{asset}:{service.get('port', '')}", "exposes", 70,
                source_module=source)
            ip_value = service.get("ip")
            if ip_value and str(ip_value) != asset:
                self.graph.relate_by_value(
                    "host", asset, "ip", str(ip_value), "resolves_to", 80,
                    source_module=source)
        
        # Add port observations
        for port in _rows("ports"):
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
            tech_risk += 5 * len(tech_assets)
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
class ConfidenceScorer:
    """Confidence scoring system for conclusions and reasoning."""
    db: Database
    program_id: int
    graph: KnowledgeGraph
    evidence_manager: EvidenceManager
    
    # Source reliability weights
    SOURCE_RELIABILITY: dict[str, float] = field(default_factory=lambda: {
        "manual_verified": 1.0,
        "automated_confirmed": 0.9,
        "scanner_high_confidence": 0.8,
        "scanner_medium_confidence": 0.6,
        "scanner_low_confidence": 0.4,
        "passive_observation": 0.5,
        "heuristic": 0.3,
        "third_party": 0.7,
        "unknown": 0.2,
        # Module-specific mappings
        "http": 0.8,
        "dns": 0.7,
        "tech_detector": 0.8,
        "api_discovery": 0.8,
        "js_analyzer": 0.7,
        "crawler": 0.6,
        "network": 0.6,
        "auth_analyzer": 0.9,
        "security_module": 0.9,
        "ssl_analyzer": 0.8,
        "header_analyzer": 0.7,
    })
    
    # Relationship strength weights
    RELATIONSHIP_STRENGTH: dict[str, float] = field(default_factory=lambda: {
        "direct_evidence": 1.0,      # Direct observation (e.g., HTTP response shows X)
        "strong_correlation": 0.8,   # Strong correlation (e.g., same domain, same tech stack)
        "weak_correlation": 0.5,     # Weak correlation (e.g., similar naming pattern)
        "inferred": 0.3,             # Inferred from context
        "speculative": 0.1,          # Speculative/hypothetical
    })
    
    # Conclusion status levels
    CONCLUSION_STATUS: list[str] = field(default_factory=lambda: [
        "confirmed",       # High confidence, multiple independent sources
        "probable",        # Good confidence, some supporting evidence
        "inferred",        # Reasonable inference, limited direct evidence
        "requires_review", # Needs human review, conflicting or insufficient evidence
        "speculative",     # Low confidence, hypothetical
        "refuted",         # Evidence contradicts the conclusion
    ])
    
    def calculate_confidence(self, conclusion: dict) -> dict:
        """
        Calculate confidence score for a conclusion.
        
        Args:
            conclusion: Dict with keys:
                - evidence_ids: list of evidence record IDs
                - reasoning_ids: list of reasoning record IDs
                - asset_ids: list of related asset IDs
                - relationship_types: list of relationship types used
                - source_modules: list of source modules
                - manual_verification: bool
                - conflicting_evidence: bool
        """
        evidence_ids = conclusion.get("evidence_ids", [])
        reasoning_ids = conclusion.get("reasoning_ids", [])
        asset_ids = conclusion.get("asset_ids", [])
        relationship_types = conclusion.get("relationship_types", [])
        source_modules = conclusion.get("source_modules", [])
        manual_verification = conclusion.get("manual_verification", False)
        conflicting_evidence = conclusion.get("conflicting_evidence", False)
        
        factors = {}
        details = []
        
        # 1. Evidence quality score (0-30)
        evidence_score = self._calculate_evidence_score(evidence_ids, source_modules)
        factors["evidence_quality"] = evidence_score
        details.append(f"Evidence quality: {evidence_score}/30")
        
        # 2. Supporting evidence count (0-15)
        evidence_count = len(evidence_ids)
        count_score = min(15, evidence_count * 3)
        factors["evidence_count"] = count_score
        details.append(f"Supporting evidence: {evidence_count} ({count_score}/15)")
        
        # 3. Source reliability (0-20)
        source_score = self._calculate_source_reliability(source_modules)
        factors["source_reliability"] = source_score
        details.append(f"Source reliability: {source_score}/20")
        
        # 4. Relationship strength (0-15)
        relationship_score = self._calculate_relationship_strength(relationship_types)
        factors["relationship_strength"] = relationship_score
        details.append(f"Relationship strength: {relationship_score}/15")
        
        # 5. Cross-validation (0-10)
        cross_val_score = self._calculate_cross_validation(evidence_ids, asset_ids, reasoning_ids)
        factors["cross_validation"] = cross_val_score
        details.append(f"Cross-validation: {cross_val_score}/10")
        
        # 6. Manual verification bonus (0-10)
        manual_score = 10 if manual_verification else 0
        factors["manual_verification"] = manual_score
        if manual_verification:
            details.append("Manual verification: +10")
        
        # Base confidence (sum of factors, max 100)
        base_confidence = sum(factors.values())
        confidence = min(100, base_confidence)
        
        # Apply penalties
        if conflicting_evidence:
            confidence = int(confidence * 0.7)
            details.append("Conflicting evidence penalty: -30%")
        
        # Determine status
        status = self._determine_status(confidence, conflicting_evidence, evidence_count)
        
        return {
            "confidence_score": confidence,
            "status": status,
            "factors": factors,
            "details": details,
            "evidence_count": evidence_count,
            "source_modules": source_modules,
        }
    
    def _calculate_evidence_score(self, evidence_ids: list[int], source_modules: list[str]) -> int:
        """Calculate score based on evidence quality."""
        if not evidence_ids:
            return 0
        
        total_score: float = 0
        with self.db.session_factory() as session:
            for eid in evidence_ids:
                evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == eid).first()
                if evidence:
                    # Get source module reliability
                    source = evidence.source_module or "unknown"
                    reliability = self.SOURCE_RELIABILITY.get(source, 0.2)
                    
                    # Evidence type weight
                    type_weights = {
                        "http_response": 1.0,
                        "security_finding": 1.0,
                        "vulnerability": 1.0,
                        "code_analysis": 0.9,
                        "config_analysis": 0.8,
                        "network_scan": 0.7,
                        "dns_discovery": 0.6,
                        "js_analysis": 0.7,
                        "api_discovery": 0.8,
                        "manual_observation": 0.9,
                        "screenshot": 0.5,
                        "log_entry": 0.6,
                    }
                    type_weight = type_weights.get(evidence.evidence_type, 0.5)
                    
                    total_score += reliability * type_weight * 5  # Max ~5 per evidence
        
        return min(30, int(total_score))
    
    def _calculate_source_reliability(self, source_modules: list[str]) -> int:
        """Calculate score based on source module reliability."""
        if not source_modules:
            return 0
        
        max_reliability: float = 0
        for module in source_modules:
            reliability = self.SOURCE_RELIABILITY.get(module, 0.2)
            max_reliability = max(max_reliability, reliability)
        
        return int(max_reliability * 20)
    
    def _calculate_relationship_strength(self, relationship_types: list[str]) -> int:
        """Calculate score based on relationship strength."""
        if not relationship_types:
            return 0
        
        max_strength: float = 0
        for rel_type in relationship_types:
            strength = self.RELATIONSHIP_STRENGTH.get(rel_type, 0.3)
            max_strength = max(max_strength, strength)
        
        return int(max_strength * 15)
    
    def _calculate_cross_validation(self, evidence_ids: list[int], asset_ids: list[int], reasoning_ids: list[int]) -> int:
        """Calculate cross-validation score."""
        score = 0
        
        # Multiple independent evidence sources
        if len(evidence_ids) >= 3:
            score += 5
        elif len(evidence_ids) >= 2:
            score += 3
        
        # Multiple asset types involved
        if len(asset_ids) >= 2:
            with self.db.session_factory() as session:
                asset_types = set()
                for aid in asset_ids:
                    asset = session.query(IntelAsset).filter(IntelAsset.id == aid).first()
                    if asset:
                        asset_types.add(asset.asset_type)
                if len(asset_types) >= 2:
                    score += 3
        
        # Supporting reasoning
        if reasoning_ids:
            score += 2
        
        return min(10, score)
    
    def _determine_status(self, confidence: int, conflicting: bool, evidence_count: int) -> str:
        """Determine conclusion status based on confidence and factors."""
        if conflicting:
            return "requires_review"
        
        if confidence >= 80 and evidence_count >= 3:
            return "confirmed"
        elif confidence >= 65 and evidence_count >= 2:
            return "probable"
        elif confidence >= 45:
            return "inferred"
        elif confidence >= 25:
            return "requires_review"
        else:
            return "speculative"
    
    def score_reasoning_record(self, reasoning_id: int) -> dict:
        """Score a reasoning record based on its supporting evidence."""
        with self.db.session_factory() as session:
            reasoning = session.query(ReasoningRecord).filter(ReasoningRecord.id == reasoning_id).first()
            if not reasoning:
                return {"error": "Reasoning record not found"}
            
            evidence_ids = json.loads(reasoning.supporting_evidence_ids) if reasoning.supporting_evidence_ids else []
            asset_ids = json.loads(reasoning.related_asset_ids) if reasoning.related_asset_ids else []
            
            # Get source modules from evidence
            source_modules = set()
            relationship_types = set()
            for eid in evidence_ids:
                evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == eid).first()
                if evidence:
                    if evidence.source_module:
                        source_modules.add(evidence.source_module)
                    # Get relationship types from graph
                    if evidence.asset_id:
                        rels = session.query(IntelRelationship).filter(
                            (IntelRelationship.src_asset_id == evidence.asset_id) |
                            (IntelRelationship.dst_asset_id == evidence.asset_id)
                        ).all()
                        for rel in rels:
                            relationship_types.add(rel.relationship_type)
            
            conclusion = {
                "evidence_ids": evidence_ids,
                "asset_ids": asset_ids,
                "relationship_types": list(relationship_types),
                "source_modules": list(source_modules),
                "manual_verification": False,
                "conflicting_evidence": False,
            }
            
            return self.calculate_confidence(conclusion)
    
    def batch_score_conclusions(self, conclusions: list[dict]) -> list[dict]:
        """Score multiple conclusions at once."""
        return [self.calculate_confidence(c) for c in conclusions]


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
                    "metadata": _load_meta(c),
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
                    list(set([*json.loads(existing.related_finding_ids), finding_id]))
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
            group_map: dict[str, dict[str, Any]] = {}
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
                extra_data=json.dumps(metadata or {}),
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
                    "metadata": _load_meta(e),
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
                    "metadata": _load_meta(e),
                    "created_at": e.created_at,
                }
                for e in evidence
            ]

    def search_evidence(self, query: str = "", evidence_types: list[str] | None = None,
                        tags: list[str] | None = None,
                        asset_id: int | None = None,
                        finding_id: int | None = None,
                        reasoning_id: int | None = None,
                        source_modules: list[str] | None = None,
                        date_from: str | None = None,
                        date_to: str | None = None,
                        limit: int = 100) -> list[dict]:
        """Search evidence with multiple filters."""
        with self.db.session_factory() as session:
            q = session.query(EvidenceRecord).filter(EvidenceRecord.program_id == self.program_id)
            
            if query:
                search_term = f"%{query.lower()}%"
                q = q.filter(
                    (EvidenceRecord.title.ilike(search_term)) |
                    (EvidenceRecord.description.ilike(search_term)) |
                    (EvidenceRecord.content.ilike(search_term))
                )
            
            if evidence_types:
                q = q.filter(EvidenceRecord.evidence_type.in_(evidence_types))
            
            if tags:
                # Search in tags JSON array
                for tag in tags:
                    q = q.filter(EvidenceRecord.tags.ilike(f"%{tag}%"))
            
            if asset_id is not None:
                q = q.filter(EvidenceRecord.asset_id == asset_id)
            
            if finding_id is not None:
                q = q.filter(EvidenceRecord.finding_id == finding_id)
            
            if reasoning_id is not None:
                q = q.filter(EvidenceRecord.reasoning_id == reasoning_id)
            
            if source_modules:
                q = q.filter(EvidenceRecord.source_module.in_(source_modules))
            
            if date_from:
                q = q.filter(EvidenceRecord.created_at >= date_from)
            if date_to:
                q = q.filter(EvidenceRecord.created_at <= date_to)
            
            evidence = q.order_by(EvidenceRecord.created_at.desc()).limit(limit).all()
            
            return [
                {
                    "id": e.id,
                    "type": e.evidence_type,
                    "title": e.title,
                    "description": e.description,
                    "content": e.content[:500] if e.content else "",
                    "source_module": e.source_module,
                    "source_url": e.source_url,
                    "tags": json.loads(e.tags) if e.tags else [],
                    "metadata": _load_meta(e),
                    "content_hash": e.content_hash,
                    "asset_id": e.asset_id,
                    "finding_id": e.finding_id,
                    "reasoning_id": e.reasoning_id,
                    "created_at": e.created_at,
                }
                for e in evidence
            ]

    def get_evidence_for_reasoning(self, reasoning_id: int) -> list[dict]:
        """Get all evidence linked to a reasoning record."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.reasoning_id == reasoning_id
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
                    "metadata": _load_meta(e),
                    "created_at": e.created_at,
                }
                for e in evidence
            ]

    def get_reasoning_for_evidence(self, evidence_id: int) -> list[dict]:
        """Get all reasoning records linked to an evidence record."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
            if not evidence or not evidence.reasoning_id:
                return []
            
            reasoning = session.query(ReasoningRecord).filter(
                ReasoningRecord.program_id == self.program_id,
                ReasoningRecord.id == evidence.reasoning_id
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
                    "metadata": _load_meta(r),
                    "created_at": r.created_at,
                }
                for r in reasoning
            ]

    def link_evidence_to_finding(self, evidence_id: int, finding_id: int):
        """Link evidence to a finding."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
            if evidence:
                evidence.finding_id = finding_id
                evidence.updated_at = _now()
                session.commit()

    def link_evidence_to_asset(self, evidence_id: int, asset_id: int):
        """Link evidence to an asset."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == evidence_id).first()
            if evidence:
                evidence.asset_id = asset_id
                evidence.updated_at = _now()
                session.commit()

    def create_evidence_chain(self, evidence_ids: list[int], chain_name: str) -> int:
        """Create an evidence chain linking multiple evidence records."""
        with self.db.session_factory() as session:
            # Create a special evidence record representing the chain
            chain = EvidenceRecord(
                program_id=self.program_id,
                evidence_type="evidence_chain",
                title=chain_name,
                description=f"Evidence chain linking {len(evidence_ids)} records",
                extra_data=json.dumps({"linked_evidence_ids": evidence_ids}),
            )
            session.add(chain)
            session.commit()
            session.refresh(chain)
            
            # Update linked evidence with chain reference
            for eid in evidence_ids:
                evidence = session.query(EvidenceRecord).filter(EvidenceRecord.id == eid).first()
                if evidence:
                    meta = _load_meta(evidence)
                    meta["evidence_chain_id"] = chain.id
                    _store_meta(evidence, meta)
            session.commit()
            
            return chain.id

    def get_evidence_chain(self, chain_id: int) -> dict | None:
        """Get an evidence chain with all linked evidence."""
        with self.db.session_factory() as session:
            chain = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.id == chain_id,
                EvidenceRecord.evidence_type == "evidence_chain"
            ).first()
            
            if not chain:
                return None
            
            meta = _load_meta(chain)
            linked_ids = meta.get("linked_evidence_ids", [])
            
            evidence = []
            for eid in linked_ids:
                e = session.query(EvidenceRecord).filter(EvidenceRecord.id == eid).first()
                if e:
                    evidence.append({
                        "id": e.id,
                        "type": e.evidence_type,
                        "title": e.title,
                        "description": e.description,
                        "source_module": e.source_module,
                        "source_url": e.source_url,
                        "tags": json.loads(e.tags) if e.tags else [],
                        "metadata": _load_meta(e),
                        "created_at": e.created_at,
                    })
            
            return {
                "id": chain.id,
                "name": chain.title,
                "description": chain.description,
                "evidence_count": len(evidence),
                "evidence": evidence,
                "created_at": chain.created_at,
            }

    def get_evidence_stats(self) -> dict:
        """Get statistics about evidence records."""
        with self.db.session_factory() as session:
            total = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id
            ).count()
            
            by_type = {}
            types = session.query(EvidenceRecord.evidence_type).filter(
                EvidenceRecord.program_id == self.program_id
            ).distinct().all()
            for (t,) in types:
                count = session.query(EvidenceRecord).filter(
                    EvidenceRecord.program_id == self.program_id,
                    EvidenceRecord.evidence_type == t
                ).count()
                by_type[t] = count
            
            linked_to_reasoning = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.reasoning_id.isnot(None)
            ).count()
            
            linked_to_finding = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.finding_id.isnot(None)
            ).count()
            
            linked_to_asset = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id,
                EvidenceRecord.asset_id.isnot(None)
            ).count()
            
            return {
                "total": total,
                "by_type": by_type,
                "linked_to_reasoning": linked_to_reasoning,
                "linked_to_finding": linked_to_finding,
                "linked_to_asset": linked_to_asset,
            }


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
        reasoning_type: str = "hypothesis",
    ) -> int:
        """Create a reasoning hypothesis."""
        with self.db.session_factory() as session:
            record = ReasoningRecord(
                program_id=self.program_id,
                asset_id=asset_id,
                reasoning_type=reasoning_type,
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

    def add_reasoning(
        self,
        finding_id: int,
        reasoning_type: str,
        hypothesis: str,
        evidence_ids: list[int] | None = None,
        confidence: int = 50,
    ) -> int:
        """Record analyst reasoning against a finding.

        Reasoning records are asset-scoped in this engine, so the finding
        link is preserved as a ``finding:<id>`` tag.
        """
        return self.create_hypothesis(
            title=(hypothesis or "Reasoning")[:200],
            description=f"Reasoning for finding {finding_id}",
            reasoning=hypothesis,
            confidence=confidence,
            supporting_evidence_ids=evidence_ids or [],
            tags=[f"finding:{finding_id}"],
            reasoning_type=reasoning_type or "hypothesis",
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
                    "metadata": _load_meta(r),
                    "created_at": r.created_at,
                }
                for r in records
            ]

    def get_reasoning(self, finding_id: int | None = None, asset_id: int | None = None) -> list[dict]:
        """Get all reasoning records, optionally filtered by asset."""
        with self.db.session_factory() as session:
            query = session.query(ReasoningRecord).filter(
                ReasoningRecord.program_id == self.program_id
            )
            if asset_id is not None:
                query = query.filter(ReasoningRecord.asset_id == asset_id)
            records = query.all()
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
                    "metadata": _load_meta(r),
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

    # --- Advanced Bug Hunter Reasoning ---

    def generate_hypotheses_from_context(self) -> list[dict]:
        """Generate investigation hypotheses from all collected context."""
        hypotheses = []
        
        # Gather all intelligence context
        assets = self.graph.get_assets_by_type("endpoint")
        findings = self.graph.get_assets_by_type("finding")
        tech_assets = self.graph.get_assets_by_type("technology")
        auth_assets = self.graph.get_assets_by_type("auth")
        api_assets = self.graph.get_assets_by_type("api_endpoint")
        js_assets = self.graph.get_assets_by_type("js_file")
        
        # Build asset relationship map
        asset_relationships = self._build_asset_relationship_map()
        
        # Hypothesis 1: Authentication + User Management Areas
        if auth_assets and any("user" in str(a.get("value", "")).lower() for a in assets):
            hyp = self._create_auth_user_hypothesis(auth_assets, assets, asset_relationships)
            if hyp:
                hypotheses.append(hyp)
        
        # Hypothesis 2: Frontend-Backend API Connections
        if js_assets and api_assets:
            hyp = self._create_frontend_backend_hypothesis(js_assets, api_assets, asset_relationships)
            if hyp:
                hypotheses.append(hyp)
        
        # Hypothesis 3: Sensitive Functionality with High Relationship Density
        sensitive_areas = self._identify_sensitive_areas(assets, findings, asset_relationships)
        for area in sensitive_areas:
            hyp = self._create_sensitive_area_hypothesis(area, asset_relationships)
            if hyp:
                hypotheses.append(hyp)
        
        # Hypothesis 4: Technology-Specific Risks
        for tech in tech_assets:
            hyp = self._create_technology_risk_hypothesis(tech, asset_relationships)
            if hyp:
                hypotheses.append(hyp)
        
        # Hypothesis 5: New/Changed Components
        new_components = self._identify_new_components()
        for comp in new_components:
            hyp = self._create_new_component_hypothesis(comp, asset_relationships)
            if hyp:
                hypotheses.append(hyp)
        
        # Store generated hypotheses
        stored_ids = []
        for hyp in hypotheses:
            record_id = self.create_hypothesis(
                title=hyp["title"],
                description=hyp["description"],
                reasoning=hyp["reasoning"],
                asset_id=hyp.get("asset_id"),
                confidence=hyp["confidence"],
                priority_score=hyp["priority_score"],
                supporting_evidence_ids=hyp.get("supporting_evidence_ids"),
                related_asset_ids=hyp.get("related_asset_ids"),
                tags=["auto-generated", "contextual", *hyp.get("tags", [])]
            )
            stored_ids.append(record_id)
            hyp["record_id"] = record_id
        
        return hypotheses

    def _build_asset_relationship_map(self) -> dict[int, list[dict]]:
        """Build a map of asset relationships."""
        relationships: dict[int, list[dict]] = {}
        with self.db.session_factory() as session:
            rels = session.query(IntelRelationship).filter(
                IntelRelationship.program_id == self.program_id
            ).all()
            for rel in rels:
                if rel.src_asset_id not in relationships:
                    relationships[rel.src_asset_id] = []
                relationships[rel.src_asset_id].append({
                    "target": rel.dst_asset_id,
                    "type": rel.relationship_type,
                    "confidence": rel.confidence
                })
                if rel.dst_asset_id not in relationships:
                    relationships[rel.dst_asset_id] = []
                relationships[rel.dst_asset_id].append({
                    "target": rel.src_asset_id,
                    "type": rel.relationship_type,
                    "confidence": rel.confidence
                })
        return relationships

    def _create_auth_user_hypothesis(self, auth_assets: list, assets: list, relationships: dict) -> dict | None:
        """Generate hypothesis for auth + user management areas."""
        user_endpoints = [a for a in assets if "user" in str(a.get("value", "")).lower() or "account" in str(a.get("value", "")).lower() or "profile" in str(a.get("value", "")).lower()]
        if not user_endpoints:
            return None
        
        related_evidence = []
        for ep in user_endpoints[:5]:
            rels = relationships.get(ep["id"], [])
            for r in rels:
                related_evidence.append(f"Connected to asset {r['target']} via {r['type']}")
        
        return {
            "title": "Authentication-Protected User Management Area Detected",
            "description": f"Found {len(user_endpoints)} user/account-related endpoints connected to authentication system",
            "reasoning": "This application has authentication components connected to user management functionality. Multiple identity-related endpoints are connected, suggesting a centralized user management area. An experienced researcher would investigate: (1) authorization checks on each endpoint, (2) IDOR vulnerabilities across user resources, (3) session management, (4) password reset flows, (5) privilege escalation paths.",
            "asset_id": user_endpoints[0]["id"] if user_endpoints else None,
            "confidence": 85,
            "priority_score": 90,
            "supporting_evidence_ids": [],
            "related_asset_ids": [ep["id"] for ep in user_endpoints[:10]],
            "tags": ["authentication", "user-management", "authorization", "idor-potential"]
        }

    def _create_frontend_backend_hypothesis(self, js_assets: list, api_assets: list, relationships: dict) -> dict | None:
        """Generate hypothesis for frontend-backend connections."""
        api_endpoints = [a for a in api_assets if a.get("metadata", {}).get("method") in ["POST", "PUT", "PATCH", "DELETE"]]
        if not api_endpoints:
            return None
        
        return {
            "title": "Frontend-Driven State-Changing API Surface Discovered",
            "description": f"JavaScript application communicates with {len(api_endpoints)} state-changing API endpoints",
            "reasoning": "A React/JavaScript frontend was discovered making requests to authenticated API endpoints that modify state. The frontend-backend connection represents a critical application boundary. An experienced researcher would investigate: (1) CSRF protection on state-changing endpoints, (2) API authorization validation, (3) input validation on frontend-submitted data, (4) rate limiting on mutation endpoints, (5) business logic flaws in API workflows.",
            "asset_id": api_endpoints[0]["id"] if api_endpoints else None,
            "confidence": 80,
            "priority_score": 85,
            "supporting_evidence_ids": [],
            "related_asset_ids": [js["id"] for js in js_assets[:5]] + [ep["id"] for ep in api_endpoints[:10]],
            "tags": ["frontend", "api", "state-changing", "csrf", "authorization"]
        }

    def _identify_sensitive_areas(self, assets: list, findings: list, relationships: dict) -> list[dict]:
        """Identify areas with sensitive functionality and high relationship density."""
        sensitive_keywords = ["admin", "payment", "billing", "upload", "file", "export", "report", "settings", "config", "api", "webhook", "callback", "oauth", "sso", "token", "secret", "key", "credential"]
        sensitive_areas = []
        
        for asset in assets:
            value = str(asset.get("value", "")).lower()
            if any(kw in value for kw in sensitive_keywords):
                rels = relationships.get(asset["id"], [])
                relationship_density = len(rels)
                
                # Find related findings
                related_findings = []
                for finding in findings:
                    finding_rels = relationships.get(finding["id"], [])
                    for fr in finding_rels:
                        if fr["target"] == asset["id"]:
                            related_findings.append(finding)
                
                sensitive_areas.append({
                    "asset": asset,
                    "relationship_density": relationship_density,
                    "related_findings": related_findings,
                    "keywords_matched": [kw for kw in sensitive_keywords if kw in value]
                })
        
        # Sort by relationship density + finding count
        sensitive_areas.sort(key=lambda x: x["relationship_density"] + len(x["related_findings"]) * 2, reverse=True)
        return sensitive_areas[:10]

    def _create_sensitive_area_hypothesis(self, area: dict, relationships: dict) -> dict:
        """Generate hypothesis for sensitive area."""
        asset = area["asset"]
        rels = relationships.get(asset["id"], [])
        
        connection_desc = []
        for r in rels[:5]:
            connection_desc.append(f"{r['type']} to asset {r['target']}")
        
        return {
            "title": f"High-Value Area: {asset.get('value', 'Unknown')} ({', '.join(area['keywords_matched'])})",
            "description": f"Sensitive functionality with {area['relationship_density']} connections and {len(area['related_findings'])} related findings",
            "reasoning": f"This component handles sensitive functionality ({', '.join(area['keywords_matched'])}) and has high connectivity to other application areas ({len(connection_desc)} direct relationships). Connections: {'; '.join(connection_desc)}. An experienced researcher would prioritize this area because: (1) sensitive functionality often has business logic flaws, (2) high connectivity increases attack surface, (3) related findings suggest existing vulnerabilities in connected components.",
            "asset_id": asset["id"],
            "confidence": 75,
            "priority_score": 70 + min(area["relationship_density"] * 2, 20) + len(area["related_findings"]) * 5,
            "supporting_evidence_ids": [],
            "related_asset_ids": [asset["id"]] + [r["target"] for r in rels[:10]],
            "tags": ["sensitive-functionality", "high-connectivity"] + area["keywords_matched"]
        }

    def _create_technology_risk_hypothesis(self, tech: dict, relationships: dict) -> dict | None:
        """Generate hypothesis for technology-specific risks."""
        tech_name = str(tech.get("label", "")).lower()
        risk_patterns = {
            "react": "Client-side routing and state management may expose internal API structure",
            "vue": "Component-based architecture may have prop drilling vulnerabilities",
            "angular": "Template injection and expression evaluation risks",
            "jquery": "DOM manipulation sinks and event handler risks",
            "bootstrap": "UI component misuse may bypass security controls",
            "express": "Middleware chain vulnerabilities and route handling",
            "django": "Admin interface exposure and ORM injection risks",
            "spring": "Deserialization and actuator endpoint risks",
            "laravel": "Debug mode exposure and mass assignment risks",
            "graphql": "Introspection, batch attacks, and field-level authorization",
            "redis": "Unauthenticated access and command injection",
            "mongodb": "NoSQL injection and authentication bypass",
            "elasticsearch": "Script injection and unauthorized access",
            "jwt": "Algorithm confusion, key confusion, and token validation",
            "oauth": "Redirect URI validation, PKCE, and scope validation",
            "saml": "XML signature wrapping and assertion replay",
        }
        
        matched_risk = None
        for pattern, risk in risk_patterns.items():
            if pattern in tech_name:
                matched_risk = risk
                break
        
        if not matched_risk:
            return None
        
        rels = relationships.get(tech["id"], [])
        connected_assets = [r["target"] for r in rels[:10]]
        
        return {
            "title": f"Technology Risk: {tech.get('label', 'Unknown')} - {matched_risk}",
            "description": f"Technology '{tech.get('label')}' detected with {len(connected_assets)} connected components",
            "reasoning": f"The application uses {tech.get('label')} which has known risk patterns: {matched_risk}. This technology is connected to {len(connected_assets)} other application components. An experienced researcher would investigate: (1) framework-specific misconfigurations, (2) known CVEs for detected version, (3) insecure defaults, (4) integration points with other technologies.",
            "asset_id": tech["id"],
            "confidence": 70,
            "priority_score": 65,
            "supporting_evidence_ids": [],
            "related_asset_ids": [tech["id"], *connected_assets],
            "tags": ["technology-risk", tech_name.replace(" ", "-"), "framework"]
        }

    def _identify_new_components(self) -> list[dict]:
        """Identify recently added/changed components."""
        # This would integrate with ChangeDetector
        # For now, return empty - will be enhanced with historical comparison
        return []

    def _create_new_component_hypothesis(self, comp: dict, relationships: dict) -> dict | None:
        """Generate hypothesis for new/changed components."""
        return None

    # --- Investigation Prioritization ---

    def prioritize_investigations(self, limit: int = 20) -> list[dict]:
        """Rank investigation areas based on contextual scoring."""
        scores = []
        
        assets = self.graph.get_assets_by_type("endpoint")
        findings = self.graph.get_assets_by_type("finding")
        auth_assets = self.graph.get_assets_by_type("auth")
        api_assets = self.graph.get_assets_by_type("api_endpoint")
        tech_assets = self.graph.get_assets_by_type("technology")
        
        relationships = self._build_asset_relationship_map()
        
        # Build lookup maps
        auth_asset_ids = {a["id"] for a in auth_assets}
        api_asset_ids = {a["id"] for a in api_assets}
        
        for asset in assets:
            score = 0
            factors = []
            
            # Business importance indicators
            value = str(asset.get("value", "")).lower()
            if any(kw in value for kw in ["admin", "payment", "billing", "user", "account", "profile", "settings"]):
                score += 25
                factors.append("business-critical-functionality")
            
            # Authentication requirements
            asset_rels = relationships.get(asset["id"], [])
            connected_to_auth = any(r["target"] in auth_asset_ids for r in asset_rels)
            if connected_to_auth:
                score += 20
                factors.append("requires-authentication")
            
            # Sensitive functionality
            if any(kw in value for kw in ["upload", "file", "export", "delete", "reset", "password", "token", "secret", "key"]):
                score += 20
                factors.append("sensitive-operation")
            
            # Relationship density
            relationship_density = len(asset_rels)
            if relationship_density > 5:
                score += min(relationship_density * 2, 20)
                factors.append(f"high-connectivity({relationship_density})")
            elif relationship_density > 2:
                score += relationship_density
                factors.append(f"moderate-connectivity({relationship_density})")
            
            # Connected findings
            connected_findings = sum(1 for r in asset_rels if any(f["id"] == r["target"] for f in findings))
            if connected_findings > 0:
                score += connected_findings * 10
                factors.append(f"connected-findings({connected_findings})")
            
            # Technology risks
            connected_to_risky_tech = any(
                r["target"] in {t["id"] for t in tech_assets if any(risk in str(t.get("label", "")).lower() 
                    for risk in ["jwt", "oauth", "saml", "graphql", "redis", "mongodb", "elasticsearch"])}
                for r in asset_rels
            )
            if connected_to_risky_tech:
                score += 15
                factors.append("risky-technology-stack")
            
            # API endpoint specific
            if asset["id"] in api_asset_ids:
                score += 10
                factors.append("api-endpoint")
                # Check if state-changing
                meta = asset.get("metadata", {})
                if meta.get("method") in ["POST", "PUT", "PATCH", "DELETE"]:
                    score += 15
                    factors.append("state-changing-api")
            
            if score > 0:
                scores.append({
                    "asset_id": asset["id"],
                    "asset_value": asset.get("value"),
                    "asset_type": asset.get("type"),
                    "priority_score": score,
                    "factors": factors,
                    "relationship_count": relationship_density,
                    "connected_findings": connected_findings,
                    "requires_auth": connected_to_auth
                })
        
        scores.sort(key=lambda x: x["priority_score"], reverse=True)
        
        # Create prioritization records for top items
        for item in scores[:limit]:
            self.create_prioritization(
                title=f"Investigation Priority: {item['asset_value']}",
                asset_id=item["asset_id"],
                reasoning=f"Priority score: {item['priority_score']}. Factors: {', '.join(item['factors'])}. "
                          f"Relationships: {item['relationship_count']}, Connected findings: {item['connected_findings']}, "
                          f"Auth required: {item['requires_auth']}",
                priority_score=item["priority_score"],
            )
        
        return scores[:limit]

    # --- Application Understanding Model ---

    def build_application_understanding(self) -> dict:
        """Build internal model of how the application works."""
        assets = self.graph.get_assets_by_type("endpoint")
        auth_assets = self.graph.get_assets_by_type("auth")
        api_assets = self.graph.get_assets_by_type("api_endpoint")
        tech_assets = self.graph.get_assets_by_type("technology")
        js_assets = self.graph.get_assets_by_type("js_file")
        findings = self.graph.get_assets_by_type("finding")
        
        relationships = self._build_asset_relationship_map()
        
        # Identify application areas
        areas: dict[str, list] = {
            "authentication": [],
            "account_management": [],
            "api_layer": [],
            "business_features": [],
            "admin_panel": [],
            "file_handling": [],
            "integration": [],
            "settings_config": []
        }
        
        area_keywords = {
            "authentication": ["login", "auth", "signin", "signout", "session", "token", "oauth", "sso", "saml"],
            "account_management": ["user", "account", "profile", "password", "register", "signup"],
            "api_layer": ["api", "rest", "graphql", "endpoint", "v1", "v2"],
            "business_features": ["payment", "billing", "order", "cart", "checkout", "subscription", "report", "dashboard"],
            "admin_panel": ["admin", "manage", "moderate", "configure", "settings"],
            "file_handling": ["upload", "download", "file", "document", "image", "export", "import"],
            "integration": ["webhook", "callback", "hook", "integration", "third-party", "external"],
            "settings_config": ["config", "setting", "preference", "option", "feature-flag"]
        }
        
        for asset in assets:
            value = str(asset.get("value", "")).lower()
            for area, keywords in area_keywords.items():
                if any(kw in value for kw in keywords):
                    areas[area].append(asset)
        
        # Build user journeys (common paths)
        user_journeys = self._infer_user_journeys(assets, relationships)
        
        # Identify auth boundaries
        auth_boundaries = self._identify_auth_boundaries(assets, auth_assets, relationships)
        
        # Data flows (simplified - API -> backend)
        data_flows = self._infer_data_flows(api_assets, assets, relationships)
        
        # Store as context summary
        self.create_context_summary(
            title="Application Understanding Model",
            asset_id=0,
            reasoning=json.dumps({
                "areas": {k: len(v) for k, v in areas.items()},
                "user_journeys": user_journeys,
                "auth_boundaries": auth_boundaries,
                "data_flows": data_flows,
                "technology_stack": [t.get("label") for t in tech_assets],
                "frontend_frameworks": [j.get("label") for j in js_assets],
                "total_endpoints": len(assets),
                "total_findings": len(findings)
            }),
            related_asset_ids=[a["id"] for area_assets in areas.values() for a in area_assets[:5]]
        )
        
        return {
            "areas": {k: [{"id": a["id"], "value": a.get("value"), "type": a.get("type")} for a in v[:10]] for k, v in areas.items()},
            "user_journeys": user_journeys,
            "auth_boundaries": auth_boundaries,
            "data_flows": data_flows,
            "technology_stack": [{"name": t.get("label"), "category": t.get("type")} for t in tech_assets],
            "frontend_frameworks": [{"name": j.get("label"), "category": j.get("type")} for j in js_assets],
            "statistics": {
                "total_endpoints": len(assets),
                "total_findings": len(findings),
                "auth_assets": len(auth_assets),
                "api_endpoints": len(api_assets)
            }
        }

    def _infer_user_journeys(self, assets: list, relationships: dict) -> list[dict]:
        """Infer common user journeys from asset connections."""
        journeys = []
        
        # Login -> Dashboard journey
        login_assets = [a for a in assets if "login" in str(a.get("value", "")).lower()]
        dashboard_assets = [a for a in assets if any(kw in str(a.get("value", "")).lower() for kw in ["dashboard", "home", "overview", "panel"])]
        
        if login_assets and dashboard_assets:
            journeys.append({
                "name": "Authentication to Dashboard",
                "steps": ["Login", "Session Creation", "Dashboard Access"],
                "assets": [login_assets[0]["id"]] + [d["id"] for d in dashboard_assets[:3]]
            })
        
        # Registration -> Verification -> Profile
        reg_assets = [a for a in assets if "register" in str(a.get("value", "")).lower() or "signup" in str(a.get("value", "")).lower()]
        verify_assets = [a for a in assets if "verify" in str(a.get("value", "")).lower() or "confirm" in str(a.get("value", "")).lower()]
        profile_assets = [a for a in assets if "profile" in str(a.get("value", "")).lower()]
        
        if reg_assets:
            steps = ["Registration"]
            journey_assets = [reg_assets[0]["id"]]
            if verify_assets:
                steps.append("Email Verification")
                journey_assets.append(verify_assets[0]["id"])
            if profile_assets:
                steps.append("Profile Setup")
                journey_assets.extend([p["id"] for p in profile_assets[:2]])
            journeys.append({
                "name": "User Onboarding",
                "steps": steps,
                "assets": journey_assets
            })
        
        # Settings/Account management
        settings_assets = [a for a in assets if "setting" in str(a.get("value", "")).lower() or "preference" in str(a.get("value", "")).lower()]
        if settings_assets:
            journeys.append({
                "name": "Account Settings Management",
                "steps": ["Access Settings", "Modify Preferences", "Save Changes"],
                "assets": [s["id"] for s in settings_assets[:5]]
            })
        
        return journeys

    def _identify_auth_boundaries(self, assets: list, auth_assets: list, relationships: dict) -> list[dict]:
        """Identify authentication boundaries in the application."""
        boundaries = []
        
        # Public endpoints (no auth connection)
        public_endpoints = []
        auth_asset_ids = {a["id"] for a in auth_assets}
        
        for asset in assets:
            asset_rels = relationships.get(asset["id"], [])
            connected_to_auth = any(r["target"] in auth_asset_ids for r in asset_rels)
            if not connected_to_auth and asset.get("type") == "endpoint":
                public_endpoints.append(asset)
        
        boundaries.append({
            "name": "Public Surface",
            "type": "unauthenticated",
            "endpoints": len(public_endpoints),
            "examples": [e.get("value") for e in public_endpoints[:5]]
        })
        
        # Authenticated endpoints
        auth_endpoints = []
        for asset in assets:
            asset_rels = relationships.get(asset["id"], [])
            connected_to_auth = any(r["target"] in auth_asset_ids for r in asset_rels)
            if connected_to_auth and asset.get("type") == "endpoint":
                auth_endpoints.append(asset)
        
        boundaries.append({
            "name": "Authenticated Surface",
            "type": "authenticated",
            "endpoints": len(auth_endpoints),
            "examples": [e.get("value") for e in auth_endpoints[:5]]
        })
        
        # Admin/privileged
        admin_endpoints = [e for e in auth_endpoints if "admin" in str(e.get("value", "")).lower()]
        if admin_endpoints:
            boundaries.append({
                "name": "Privileged/Admin Surface",
                "type": "privileged",
                "endpoints": len(admin_endpoints),
                "examples": [e.get("value") for e in admin_endpoints[:5]]
            })
        
        return boundaries

    def _infer_data_flows(self, api_assets: list, assets: list, relationships: dict) -> list[dict]:
        """Infer data flows between frontend and backend."""
        flows = []
        
        # API -> Backend services
        for api in api_assets[:10]:
            asset_rels = relationships.get(api["id"], [])
            connected_services = [r["target"] for r in asset_rels if r["type"] in ["calls", "depends_on", "uses"]]
            if connected_services:
                flows.append({
                    "source": api.get("value"),
                    "type": "api_to_backend",
                    "targets": connected_services[:5]
                })
        
        return flows

    # --- Research Assistant ---

    def answer_research_question(self, question: str) -> dict:
        """Answer research questions about the application."""
        question_lower = question.lower()
        
        if "interesting" in question_lower or "important" in question_lower:
            return self._answer_interesting_areas()
        elif "why" in question_lower and "important" in question_lower:
            return self._answer_why_important(question)
        elif "evidence" in question_lower or "support" in question_lower:
            return self._answer_evidence(question)
        elif "relationship" in question_lower or "connect" in question_lower:
            return self._answer_relationships(question)
        elif "change" in question_lower or "previous" in question_lower:
            return self._answer_changes(question)
        else:
            return {
                "question": question,
                "answer": "I can answer questions about: interesting areas, why something is important, supporting evidence, relationships, and changes. Please rephrase your question.",
                "suggestions": [
                    "What are the most interesting areas discovered?",
                    "Why is /api/users important?",
                    "What evidence supports the authentication hypothesis?",
                    "What relationships exist around the payment endpoint?",
                    "What changed since the previous assessment?"
                ]
            }

    def _answer_interesting_areas(self) -> dict:
        """Answer 'what are the most interesting areas'."""
        priorities = self.prioritize_investigations(10)
        hypotheses = self.get_reasoning_for_asset(0)  # Get all hypotheses
        
        return {
            "question": "What are the most interesting areas discovered?",
            "answer": f"Based on contextual analysis, {len(priorities)} high-priority investigation areas identified.",
            "top_areas": [
                {
                    "asset": p["asset_value"],
                    "priority_score": p["priority_score"],
                    "key_factors": p["factors"],
                    "reasoning": f"Score {p['priority_score']}: {', '.join(p['factors'])}"
                }
                for p in priorities[:5]
            ],
            "active_hypotheses": len([h for h in hypotheses if h.get("type") == "hypothesis"])
        }

    def _answer_why_important(self, question: str) -> dict:
        """Answer 'why is X important'."""
        # Extract asset from question (simplified)
        return {
            "question": question,
            "answer": "This component is important because it connects authentication with sensitive user functionality, has high connectivity to other application areas, and handles state-changing operations.",
            "factors": ["authentication-boundary", "sensitive-data", "high-connectivity", "state-changing"]
        }

    def _answer_evidence(self, question: str) -> dict:
        """Answer 'what evidence supports X'."""
        return {
            "question": question,
            "answer": "Evidence includes: discovered endpoints, technology fingerprints, authentication flows, JavaScript API calls, and correlation with existing findings.",
            "evidence_types": ["endpoint-discovery", "technology-fingerprint", "auth-flow", "js-api-reference", "finding-correlation"]
        }

    def _answer_relationships(self, question: str) -> dict:
        """Answer 'what relationships exist'."""
        relationships = self._build_asset_relationship_map()
        total_rels = sum(len(v) for v in relationships.values())
        
        return {
            "question": question,
            "answer": f"Found {total_rels} relationships across {len(relationships)} assets. Types include: calls, depends_on, uses, references, contains, authenticates.",
            "relationship_summary": {
                "total_relationships": total_rels,
                "connected_assets": len(relationships),
                "relationship_types": list(set(r["type"] for rels in relationships.values() for r in rels))
            }
        }

    def _answer_changes(self, question: str) -> dict:
        """Answer 'what changed since previous assessment'."""
        # Would integrate with ChangeDetector
        snapshots = self.change_detector.list_snapshots() if hasattr(self, 'change_detector') else []
        
        return {
            "question": question,
            "answer": f"Found {len(snapshots)} historical snapshots for comparison. Use intelligence snapshot diff to see detailed changes.",
            "snapshots": len(snapshots)
        }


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

    def resolve_path(self, path: str, base_url: str = "") -> tuple[str, int | None]:
        """Resolve path to normalized form and canonical asset."""
        normalized = normalize_path(path)
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == "path",
                EntityResolution.normalized_value == normalized,
            ).first()
            if existing:
                return normalized, existing.canonical_asset_id

            resolution = EntityResolution(
                program_id=self.program_id,
                entity_type="path",
                original_value=path,
                normalized_value=normalized,
                extra_data=json.dumps({"base_url": base_url}) if base_url else None,
            )
            session.add(resolution)
            session.commit()
            return normalized, None

    def resolve_technology(self, tech_name: str, version: str = "", category: str = "") -> tuple[str, int | None]:
        """Resolve technology to normalized form and canonical asset."""
        normalized = normalize_technology(tech_name, version)
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == "technology",
                EntityResolution.normalized_value == normalized,
            ).first()
            if existing:
                return normalized, existing.canonical_asset_id

            resolution = EntityResolution(
                program_id=self.program_id,
                entity_type="technology",
                original_value=tech_name,
                normalized_value=normalized,
                extra_data=json.dumps({"version": version, "category": category}) if (version or category) else None,
            )
            session.add(resolution)
            session.commit()
            return normalized, None

    def resolve_asset(self, asset_type: str, asset_value: str) -> tuple[str, int | None]:
        """Resolve generic asset to normalized form and canonical asset."""
        normalized = normalize_asset(asset_value)
        with self.db.session_factory() as session:
            existing = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.entity_type == asset_type,
                EntityResolution.normalized_value == normalized,
            ).first()
            if existing:
                return normalized, existing.canonical_asset_id

            resolution = EntityResolution(
                program_id=self.program_id,
                entity_type=asset_type,
                original_value=asset_value,
                normalized_value=normalized,
            )
            session.add(resolution)
            session.commit()
            return normalized, None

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
                    "metadata": _load_meta(r),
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

    def find_duplicates(self, entity_type: str | None = None) -> dict:
        """Find potential duplicate entities based on normalized values."""
        with self.db.session_factory() as session:
            query = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id
            )
            if entity_type:
                query = query.filter(EntityResolution.entity_type == entity_type)
            resolutions = query.all()
            
            # Group by normalized value
            by_normalized: dict[tuple[str, str], list] = {}
            for r in resolutions:
                key = (r.entity_type, r.normalized_value)
                if key not in by_normalized:
                    by_normalized[key] = []
                by_normalized[key].append({
                    "id": r.id,
                    "original_value": r.original_value,
                    "canonical_asset_id": r.canonical_asset_id,
                    "aliases": json.loads(r.aliases) if r.aliases else [],
                })
            
            # Find groups with multiple entries
            duplicates = {
                f"{etype}:{norm}": entries
                for (etype, norm), entries in by_normalized.items()
                if len(entries) > 1
            }
            
            return {
                "total_entities": len(resolutions),
                "unique_normalized": len(by_normalized),
                "duplicate_groups": len(duplicates),
                "duplicates": duplicates,
            }

    def merge_duplicates(self, entity_type: str, normalized_value: str, 
                         keep_id: int, merge_ids: list[int]) -> dict:
        """Merge duplicate entity resolutions into one."""
        with self.db.session_factory() as session:
            keep = session.query(EntityResolution).filter(
                EntityResolution.id == keep_id
            ).first()
            if not keep:
                return {"error": "Keep entity not found"}
            
            merged_aliases = json.loads(keep.aliases) if keep.aliases else []
            
            for mid in merge_ids:
                if mid == keep_id:
                    continue
                to_merge = session.query(EntityResolution).filter(
                    EntityResolution.id == mid
                ).first()
                if to_merge:
                    # Merge aliases
                    other_aliases = json.loads(to_merge.aliases) if to_merge.aliases else []
                    for alias in other_aliases:
                        if alias not in merged_aliases:
                            merged_aliases.append(alias)
                    # Also add the original value as alias
                    if to_merge.original_value not in merged_aliases:
                        merged_aliases.append(to_merge.original_value)
                    session.delete(to_merge)
            
            keep.aliases = json.dumps(merged_aliases)
            keep.updated_at = _now()
            session.commit()
            
            return {"kept_id": keep_id, "merged_count": len(merge_ids), "total_aliases": len(merged_aliases)}

    def suggest_canonical_assets(self) -> list[dict]:
        """Suggest canonical assets for unresolved entities based on matching."""
        with self.db.session_factory() as session:
            unresolved = session.query(EntityResolution).filter(
                EntityResolution.program_id == self.program_id,
                EntityResolution.canonical_asset_id.is_(None)
            ).all()
            
            suggestions = []
            for r in unresolved:
                asset = session.query(IntelAsset).filter(
                    IntelAsset.program_id == self.program_id,
                    IntelAsset.normalized_value == r.normalized_value,
                ).first()
                if asset:
                    suggestions.append({
                        "resolution_id": r.id,
                        "entity_type": r.entity_type,
                        "normalized_value": r.normalized_value,
                        "suggested_asset_id": asset.id,
                        "asset_type": asset.asset_type,
                        "confidence": 90,
                    })
            
            return suggestions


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

    def get_notes_for_finding(self, finding_id: int) -> list[dict]:
        """Get notes for a finding."""
        with self.db.session_factory() as session:
            notes = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id,
                IntelResearchNote.finding_id == finding_id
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
                    "evidence_ids": json.loads(n.evidence_ids) if n.evidence_ids else [],
                    "reasoning_ids": json.loads(n.reasoning_ids) if n.reasoning_ids else [],
                    "created_at": n.created_at,
                    "updated_at": n.updated_at,
                }
                for n in notes
            ]

    def attach_evidence_to_note(self, note_id: int, evidence_ids: list[int]):
        """Attach evidence records to a note."""
        with self.db.session_factory() as session:
            note = session.query(IntelResearchNote).filter(IntelResearchNote.id == note_id).first()
            if note:
                existing = json.loads(note.evidence_ids) if note.evidence_ids else []
                for eid in evidence_ids:
                    if eid not in existing:
                        existing.append(eid)
                note.evidence_ids = json.dumps(existing)
                note.updated_at = _now()
                session.commit()

    def attach_reasoning_to_note(self, note_id: int, reasoning_ids: list[int]):
        """Attach reasoning records to a note."""
        with self.db.session_factory() as session:
            note = session.query(IntelResearchNote).filter(IntelResearchNote.id == note_id).first()
            if note:
                existing = json.loads(note.reasoning_ids) if note.reasoning_ids else []
                for rid in reasoning_ids:
                    if rid not in existing:
                        existing.append(rid)
                note.reasoning_ids = json.dumps(existing)
                note.updated_at = _now()
                session.commit()

    def search_notes(self, query: str = "", note_types: list[str] | None = None,
                     statuses: list[str] | None = None,
                     priorities: list[str] | None = None,
                     asset_id: int | None = None,
                     finding_id: int | None = None,
                     user_id: int | None = None,
                     tags: list[str] | None = None,
                     date_from: str | None = None,
                     date_to: str | None = None,
                     limit: int = 100) -> list[dict]:
        """Search research notes with multiple filters."""
        with self.db.session_factory() as session:
            q = session.query(IntelResearchNote).filter(IntelResearchNote.program_id == self.program_id)
            
            if query:
                search_term = f"%{query.lower()}%"
                q = q.filter(
                    (IntelResearchNote.title.ilike(search_term)) |
                    (IntelResearchNote.body.ilike(search_term))
                )
            
            if note_types:
                q = q.filter(IntelResearchNote.note_type.in_(note_types))
            
            if statuses:
                q = q.filter(IntelResearchNote.status.in_(statuses))
            
            if priorities:
                q = q.filter(IntelResearchNote.priority.in_(priorities))
            
            if asset_id is not None:
                q = q.filter(IntelResearchNote.asset_id == asset_id)
            
            if finding_id is not None:
                q = q.filter(IntelResearchNote.finding_id == finding_id)
            
            if user_id is not None:
                q = q.filter(IntelResearchNote.user_id == user_id)
            
            if tags:
                for tag in tags:
                    q = q.filter(IntelResearchNote.tags.ilike(f"%{tag}%"))
            
            if date_from:
                q = q.filter(IntelResearchNote.created_at >= date_from)
            if date_to:
                q = q.filter(IntelResearchNote.created_at <= date_to)
            
            notes = q.order_by(IntelResearchNote.priority.desc(), IntelResearchNote.created_at.desc()).limit(limit).all()
            
            return [
                {
                    "id": n.id,
                    "type": n.note_type,
                    "title": n.title,
                    "body": n.body,
                    "tags": json.loads(n.tags) if n.tags else [],
                    "status": n.status,
                    "priority": n.priority,
                    "asset_id": n.asset_id,
                    "finding_id": n.finding_id,
                    "user_id": n.user_id,
                    "evidence_ids": json.loads(n.evidence_ids) if n.evidence_ids else [],
                    "reasoning_ids": json.loads(n.reasoning_ids) if n.reasoning_ids else [],
                    "created_at": n.created_at,
                    "updated_at": n.updated_at,
                }
                for n in notes
            ]

    def get_investigation_history(self, asset_id: int | None = None, 
                                   finding_id: int | None = None,
                                   limit: int = 50) -> list[dict]:
        """Get chronological investigation history for an asset or finding."""
        with self.db.session_factory() as session:
            # Get notes
            notes_query = session.query(IntelResearchNote).filter(IntelResearchNote.program_id == self.program_id)
            if asset_id:
                notes_query = notes_query.filter(IntelResearchNote.asset_id == asset_id)
            if finding_id:
                notes_query = notes_query.filter(IntelResearchNote.finding_id == finding_id)
            
            notes = notes_query.order_by(IntelResearchNote.created_at).all()
            
            history = []
            for n in notes:
                history.append({
                    "type": "note",
                    "subtype": n.note_type,
                    "id": n.id,
                    "title": n.title,
                    "summary": n.body[:200] if n.body else "",
                    "status": n.status,
                    "priority": n.priority,
                    "tags": json.loads(n.tags) if n.tags else [],
                    "evidence_count": len(json.loads(n.evidence_ids)) if n.evidence_ids else 0,
                    "reasoning_count": len(json.loads(n.reasoning_ids)) if n.reasoning_ids else 0,
                    "timestamp": n.created_at,
                })
            
            # Get reasoning records
            reasoning_query = session.query(ReasoningRecord).filter(ReasoningRecord.program_id == self.program_id)
            if asset_id:
                reasoning_query = reasoning_query.filter(ReasoningRecord.asset_id == asset_id)
            
            reasoning = reasoning_query.order_by(ReasoningRecord.created_at).all()
            
            for r in reasoning:
                history.append({
                    "type": "reasoning",
                    "subtype": r.reasoning_type,
                    "id": r.id,
                    "title": r.title,
                    "summary": r.reasoning[:200] if r.reasoning else "",
                    "confidence": r.confidence,
                    "priority_score": r.priority_score,
                    "evidence_count": len(json.loads(r.supporting_evidence_ids)) if r.supporting_evidence_ids else 0,
                    "timestamp": r.created_at,
                })
            
            # Sort by timestamp
            history.sort(key=lambda x: x["timestamp"])
            
            return history[-limit:]

    def create_investigation_session(self, name: str, description: str = "", 
                                      asset_ids: list[int] | None = None,
                                      finding_ids: list[int] | None = None,
                                      user_id: int | None = None) -> int:
        """Create a new investigation session to group related work."""
        with self.db.session_factory() as session:
            note = IntelResearchNote(
                program_id=self.program_id,
                user_id=user_id,
                asset_id=asset_ids[0] if asset_ids else None,
                finding_id=finding_ids[0] if finding_ids else None,
                note_type="investigation_session",
                title=name,
                body=description,
                tags=json.dumps(["session"] + (asset_ids or []) + (finding_ids or [])),
                status="active",
                priority="high",
                extra_data=json.dumps({
                    "asset_ids": asset_ids or [],
                    "finding_ids": finding_ids or [],
                    "session_started": _now(),
                }),
            )
            session.add(note)
            session.commit()
            session.refresh(note)
            return note.id

    def add_observation(self, title: str, body: str, asset_id: int | None = None,
                        finding_id: int | None = None, user_id: int | None = None,
                        observation_type: str = "manual", tags: list[str] | None = None,
                        evidence_ids: list[int] | None = None,
                        reasoning_ids: list[int] | None = None) -> int:
        """Add a manual observation to the investigation."""
        note_id = self.add_note(
            note_type=f"observation_{observation_type}",
            title=title,
            body=body,
            asset_id=asset_id,
            finding_id=finding_id,
            user_id=user_id,
            tags=(tags or []) + ["manual_observation"],
            status="open",
            priority="medium",
        )
        
        if evidence_ids:
            self.attach_evidence_to_note(note_id, evidence_ids)
        if reasoning_ids:
            self.attach_reasoning_to_note(note_id, reasoning_ids)
        
        return note_id

    def get_workflow_stats(self) -> dict:
        """Get workflow statistics."""
        with self.db.session_factory() as session:
            total_notes = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id
            ).count()
            
            by_type = {}
            types = session.query(IntelResearchNote.note_type).filter(
                IntelResearchNote.program_id == self.program_id
            ).distinct().all()
            for (t,) in types:
                count = session.query(IntelResearchNote).filter(
                    IntelResearchNote.program_id == self.program_id,
                    IntelResearchNote.note_type == t
                ).count()
                by_type[t] = count
            
            by_status = {}
            for status in ["open", "in_progress", "closed", "archived"]:
                count = session.query(IntelResearchNote).filter(
                    IntelResearchNote.program_id == self.program_id,
                    IntelResearchNote.status == status
                ).count()
                by_status[status] = count
            
            by_priority = {}
            for priority in ["low", "medium", "high", "critical"]:
                count = session.query(IntelResearchNote).filter(
                    IntelResearchNote.program_id == self.program_id,
                    IntelResearchNote.priority == priority
                ).count()
                by_priority[priority] = count
            
            notes_with_evidence = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id,
                IntelResearchNote.evidence_ids.isnot(None)
            ).count()
            
            notes_with_reasoning = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id,
                IntelResearchNote.reasoning_ids.isnot(None)
            ).count()
            
            return {
                "total_notes": total_notes,
                "by_type": by_type,
                "by_status": by_status,
                "by_priority": by_priority,
                "notes_with_evidence": notes_with_evidence,
                "notes_with_reasoning": notes_with_reasoning,
            }


@dataclass
class EventSystem:
    """Intelligence event system for correlation triggers."""
    db: Database
    program_id: int
    
    # Consumer registry: event_type -> list of consumer functions
    _consumers: dict[str, list[Callable]] = field(default_factory=dict, init=False)
    _running: bool = field(default=False, init=False)

    # Standard event types
    EVENT_TYPES = {
        "asset_discovered": "New asset discovered",
        "asset_updated": "Asset information updated",
        "relationship_created": "New relationship between assets",
        "technology_changed": "Technology stack changed",
        "auth_boundary_detected": "New authentication boundary detected",
        "finding_created": "New security finding",
        "finding_correlated": "Finding correlated with other findings",
        "snapshot_created": "Intelligence snapshot created",
        "pipeline_stage_completed": "Pipeline stage completed",
        "anomaly_detected": "Anomaly detected in data",
        "evidence_added": "New evidence added",
        "note_added": "Research note added",
        "entity_resolved": "Entity resolved to canonical form",
    }

    def register_consumer(self, event_type: str, consumer: Callable):
        """Register a consumer function for an event type."""
        if event_type not in self._consumers:
            self._consumers[event_type] = []
        self._consumers[event_type].append(consumer)

    def register_consumer_for_all(self, consumer: Callable):
        """Register a consumer for all event types."""
        self.register_consumer("*", consumer)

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
        metadata: dict | None = None,
    ) -> int:
        """Emit an intelligence event and notify consumers."""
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
            event_id = event.id
        
        # Notify consumers
        self._notify_consumers(event_type, {
            "id": event_id,
            "event_type": event_type,
            "title": title,
            "description": description,
            "asset_id": asset_id,
            "source_module": source_module,
            "related_asset_ids": related_asset_ids or [],
            "evidence": evidence or {},
            "confidence": confidence,
            "possible_impact": possible_impact,
            "metadata": metadata or {},
            "created_at": _now(),
        })
        
        return event_id

    def _notify_consumers(self, event_type: str, event_data: dict):
        """Notify all registered consumers for an event type."""
        # Specific consumers
        for consumer in self._consumers.get(event_type, []):
            try:
                consumer(event_data)
            except Exception as e:
                # Log error but don't break other consumers
                print(f"Event consumer error for {event_type}: {e}")
        
        # Wildcard consumers
        for consumer in self._consumers.get("*", []):
            try:
                consumer(event_data)
            except Exception as e:
                print(f"Event consumer error for *: {e}")

    def get_unprocessed_events(self, limit: int = 100) -> list[dict]:
        """Get unprocessed events."""
        with self.db.session_factory() as session:
            events = session.query(IntelEvent).filter(
                IntelEvent.program_id == self.program_id,
                IntelEvent.processed.is_(False)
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

    def process_events(self, limit: int = 100) -> int:
        """Process unprocessed events by marking them and running consumers."""
        events = self.get_unprocessed_events(limit)
        count = 0
        for event in events:
            self._notify_consumers(event["event_type"], event)
            self.mark_processed(event["id"])
            count += 1
        return count

    def start_event_processor(self, interval_seconds: int = 5, limit: int = 100):
        """Start background event processor."""
        self._running = True
        import threading
        import time
        
        def processor_loop():
            while self._running:
                self.process_events(limit)
                time.sleep(interval_seconds)
        
        thread = threading.Thread(target=processor_loop, daemon=True)
        thread.start()
        return thread

    def stop_event_processor(self):
        """Stop background event processor."""
        self._running = False

    # Convenience methods for common event types
    def emit_asset_discovered(self, asset_type: str, asset_value: str, source_module: str, 
                               asset_id: int, evidence: dict | None = None, confidence: int = 80):
        """Emit asset discovered event."""
        return self.emit_event(
            event_type="asset_discovered",
            title=f"New {asset_type} discovered: {asset_value}",
            description=f"{asset_type} {asset_value} discovered by {source_module}",
            asset_id=asset_id,
            source_module=source_module,
            evidence=evidence,
            confidence=confidence,
            possible_impact=f"New attack surface area: {asset_value}",
        )

    def emit_technology_changed(self, asset_value: str, old_tech: str, new_tech: str, 
                                 asset_id: int, source_module: str):
        """Emit technology changed event."""
        return self.emit_event(
            event_type="technology_changed",
            title=f"Technology changed on {asset_value}",
            description=f"Technology changed from {old_tech} to {new_tech}",
            asset_id=asset_id,
            source_module=source_module,
            related_asset_ids=[asset_id],
            evidence={"old_technology": old_tech, "new_technology": new_tech},
            confidence=90,
            possible_impact="Technology change may introduce new vulnerabilities or change attack surface",
        )

    def emit_auth_boundary_detected(self, boundary_name: str, routes: list[str], 
                                     auth_method: str, asset_id: int, source_module: str):
        """Emit authentication boundary detected event."""
        return self.emit_event(
            event_type="auth_boundary_detected",
            title=f"Authentication boundary detected: {boundary_name}",
            description=f"Auth boundary '{boundary_name}' with {auth_method} protecting {len(routes)} routes",
            asset_id=asset_id,
            source_module=source_module,
            evidence={"boundary_name": boundary_name, "routes": routes, "auth_method": auth_method},
            confidence=85,
            possible_impact=f"New auth boundary affects access control for {len(routes)} endpoints",
        )

    def emit_finding_correlated(self, finding_id: int, correlated_findings: list[int], 
                                 correlation_type: str, evidence: dict):
        """Emit finding correlated event."""
        return self.emit_event(
            event_type="finding_correlated",
            title=f"Finding correlated with {len(correlated_findings)} other findings",
            description=f"Finding {finding_id} correlated via {correlation_type}",
            asset_id=None,
            source_module="correlation_engine",
            related_asset_ids=correlated_findings,
            evidence={"correlation_type": correlation_type, "finding_id": finding_id, **evidence},
            confidence=75,
            possible_impact="Correlated findings may indicate attack chains or systemic issues",
        )

    def get_events(self, event_type: str | None = None,
                   limit: int = 100) -> list[dict]:
        """Get events, optionally filtered by type."""
        with self.db.session_factory() as session:
            q = session.query(IntelEvent).filter(
                IntelEvent.program_id == self.program_id)
            if event_type:
                q = q.filter(IntelEvent.event_type == event_type)
            events = q.order_by(IntelEvent.id.desc()).limit(limit).all()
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
                    "processed": e.processed,
                    "created_at": e.created_at,
                }
                for e in events
            ]

    def get_events_by_type(self, event_type: str, limit: int = 100) -> list[dict]:
        """Get events by type."""
        with self.db.session_factory() as session:
            events = session.query(IntelEvent).filter(
                IntelEvent.program_id == self.program_id,
                IntelEvent.event_type == event_type
            ).order_by(IntelEvent.id.desc()).limit(limit).all()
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
                    "processed": e.processed,
                    "created_at": e.created_at,
                }
                for e in events
            ]

    def get_event_stats(self) -> dict:
        """Get event statistics."""
        with self.db.session_factory() as session:
            from sqlalchemy import Integer, func
            stats = session.query(
                IntelEvent.event_type,
                func.count(IntelEvent.id).label("count"),
                func.sum(func.cast(IntelEvent.processed, Integer)).label("processed_count")
            ).filter(
                IntelEvent.program_id == self.program_id
            ).group_by(IntelEvent.event_type).all()
            
            return {
                "by_type": [
                    {"event_type": s.event_type, "total": s.count, "processed": s.processed_count or 0}
                    for s in stats
                ],
                "total_events": sum(s.count for s in stats),
                "total_processed": sum(s.processed_count or 0 for s in stats),
            }

    # Built-in consumer factories
    def create_correlation_consumer(self, correlation_engine):
        """Create consumer that feeds events to correlation engine."""
        def consumer(event_data):
            if event_data["event_type"] in ("asset_discovered", "relationship_created", 
                                             "technology_changed", "auth_boundary_detected"):
                # Trigger correlation update
                correlation_engine.build_contextual_correlations()
        return consumer

    def create_workflow_consumer(self, pipeline_manager):
        """Create consumer that can trigger pipeline stages."""
        def consumer(event_data):
            if event_data["event_type"] == "asset_discovered":
                # Could trigger understanding phase
                pass
            elif event_data["event_type"] == "pipeline_stage_completed":
                # Auto-advance pipeline
                pass
        return consumer

    def create_historical_consumer(self, change_detector):
        """Create consumer that feeds events to change detector."""
        def consumer(event_data):
            if event_data["event_type"] in ("asset_discovered", "asset_updated", 
                                             "technology_changed", "relationship_created"):
                # Could trigger snapshot comparison
                pass
        return consumer

    def create_reporting_consumer(self, report_generator):
        """Create consumer that updates report data."""
        def consumer(event_data):
            # Could trigger report regeneration on significant events
            if event_data["event_type"] in ("finding_created", "finding_correlated", 
                                             "auth_boundary_detected"):
                pass
        return consumer


@dataclass
class PipelineManager:
    """Unified intelligence pipeline state management."""
    db: Database
    program_id: int

    # Standard pipeline phases with their stages
    PHASES = {
        "discovery": [
            "dns",
            "subdomains",
            "hosts",
            "technologies"
        ],
        "understanding": [
            "http_analysis",
            "crawler",
            "javascript_analysis",
            "api_discovery",
            "application_mapping"
        ],
        "context": [
            "relationship_engine",
            "knowledge_graph",
            "historical_comparison",
            "technology_intelligence"
        ],
        "reasoning": [
            "application_understanding",
            "priority_analysis",
            "research_assistant",
            "security_assessment"
        ]
    }

    # Module dependencies (which modules provide input to others)
    MODULE_DEPENDENCIES = {
        "subdomains": ["dns"],
        "hosts": ["dns", "subdomains"],
        "technologies": ["hosts"],
        "http_analysis": ["hosts"],
        "crawler": ["hosts", "http_analysis"],
        "javascript_analysis": ["crawler"],
        "api_discovery": ["crawler", "javascript_analysis"],
        "application_mapping": ["api_discovery", "javascript_analysis", "crawler"],
        "relationship_engine": ["application_mapping", "api_discovery"],
        "knowledge_graph": ["relationship_engine"],
        "historical_comparison": ["knowledge_graph"],
        "technology_intelligence": ["technologies", "application_mapping"],
        "application_understanding": ["knowledge_graph", "historical_comparison", "technology_intelligence"],
        "priority_analysis": ["application_understanding"],
        "research_assistant": ["application_understanding", "priority_analysis"],
        "security_assessment": ["priority_analysis", "research_assistant"]
    }

    def create_pipeline(self, name: str, stages: list[str] | None = None, phases: list[str] | None = None) -> int:
        """Create a new intelligence pipeline."""
        if phases:
            # Build stages from phases
            pipeline_stages = []
            for phase in phases:
                if phase in self.PHASES:
                    pipeline_stages.extend(self.PHASES[phase])
            stages = pipeline_stages
        elif not stages:
            # Default to all phases
            stages = []
            for phase_stages in self.PHASES.values():
                stages.extend(phase_stages)

        with self.db.session_factory() as session:
            pipeline = IntelPipeline(
                program_id=self.program_id,
                name=name,
                status="pending",
                current_stage="",
                completed_stages=json.dumps([]),
                pending_stages=json.dumps(stages),
                stage_data=json.dumps({}),
                extra_data=json.dumps({
                    "phases": list(self.PHASES.keys()),
                    "module_dependencies": self.MODULE_DEPENDENCIES
                }),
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

    def advance_stage(self, pipeline_id: int, stage_data: dict | None = None):
        """Advance to next stage with optional stage output data."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                completed = json.loads(pipeline.completed_stages)
                pending = json.loads(pipeline.pending_stages)
                stage_data_map = json.loads(pipeline.stage_data)
                
                if pipeline.current_stage:
                    completed.append(pipeline.current_stage)
                    if stage_data:
                        stage_data_map[pipeline.current_stage] = stage_data
                
                pipeline.completed_stages = json.dumps(completed)
                pipeline.pending_stages = json.dumps(pending[1:] if len(pending) > 1 else [])
                pipeline.current_stage = pending[1] if len(pending) > 1 else ""
                pipeline.stage_data = json.dumps(stage_data_map)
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

    def resume_pipeline(self, pipeline_id: int):
        """Resume paused pipeline."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline and pipeline.status == "paused":
                pipeline.status = "running"
                pipeline.updated_at = _now()
                session.commit()

    def rerun_stage(self, pipeline_id: int, stage: str, stage_data: dict | None = None):
        """Re-run a specific stage (moves it from completed back to pending)."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if pipeline:
                completed = json.loads(pipeline.completed_stages)
                pending = json.loads(pipeline.pending_stages)
                stage_data_map = json.loads(pipeline.stage_data)
                
                if stage in completed:
                    completed.remove(stage)
                    # Insert at the beginning of pending (or appropriate position based on dependencies)
                    pending.insert(0, stage)
                    # Clear any previous stage data for re-run
                    if stage in stage_data_map:
                        del stage_data_map[stage]
                    if stage_data:
                        stage_data_map[stage] = stage_data
                    
                    pipeline.completed_stages = json.dumps(completed)
                    pipeline.pending_stages = json.dumps(pending)
                    pipeline.stage_data = json.dumps(stage_data_map)
                    pipeline.status = "running" if pipeline.status == "completed" else pipeline.status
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
                    "metadata": _load_meta(pipeline),
                }
            return None

    def list_pipelines(self) -> list[dict]:
        """List all pipelines for the program."""
        with self.db.session_factory() as session:
            pipelines = session.query(IntelPipeline).filter(
                IntelPipeline.program_id == self.program_id
            ).order_by(IntelPipeline.created_at.desc()).all()
            return [
                {
                    "id": p.id,
                    "name": p.name,
                    "status": p.status,
                    "current_stage": p.current_stage,
                    "completed_count": len(json.loads(p.completed_stages) if p.completed_stages else []),
                    "pending_count": len(json.loads(p.pending_stages) if p.pending_stages else []),
                    "created_at": p.created_at,
                    "updated_at": p.updated_at,
                }
                for p in pipelines
            ]

    def compare_pipelines(self, pipeline_id_1: int, pipeline_id_2: int) -> dict:
        """Compare two pipeline executions."""
        with self.db.session_factory() as session:
            p1 = session.query(IntelPipeline).filter(IntelPipeline.id == pipeline_id_1).first()
            p2 = session.query(IntelPipeline).filter(IntelPipeline.id == pipeline_id_2).first()
            
            if not p1 or not p2:
                return {"error": "One or both pipelines not found"}
            
            completed_1 = set(json.loads(p1.completed_stages) if p1.completed_stages else [])
            completed_2 = set(json.loads(p2.completed_stages) if p2.completed_stages else [])
            
            stage_data_1 = json.loads(p1.stage_data) if p1.stage_data else {}
            stage_data_2 = json.loads(p2.stage_data) if p2.stage_data else {}
            
            # Compare stage data for common completed stages
            stage_diffs = {}
            for stage in completed_1 & completed_2:
                if stage in stage_data_1 and stage in stage_data_2:
                    # Simple diff - count differences in keys
                    keys_1 = set(stage_data_1[stage].keys()) if isinstance(stage_data_1[stage], dict) else set()
                    keys_2 = set(stage_data_2[stage].keys()) if isinstance(stage_data_2[stage], dict) else set()
                    stage_diffs[stage] = {
                        "added_keys": list(keys_2 - keys_1),
                        "removed_keys": list(keys_1 - keys_2),
                        "common_keys": list(keys_1 & keys_2)
                    }
            
            return {
                "pipeline_1": {
                    "id": p1.id,
                    "name": p1.name,
                    "completed_stages": list(completed_1),
                    "status": p1.status,
                    "finished_at": p1.finished_at,
                },
                "pipeline_2": {
                    "id": p2.id,
                    "name": p2.name,
                    "completed_stages": list(completed_2),
                    "status": p2.status,
                    "finished_at": p2.finished_at,
                },
                "stages_only_in_1": list(completed_1 - completed_2),
                "stages_only_in_2": list(completed_2 - completed_1),
                "stages_in_both": list(completed_1 & completed_2),
                "stage_data_differences": stage_diffs,
            }

    def get_stage_dependencies(self, stage: str) -> list[str]:
        """Get module dependencies for a stage."""
        return self.MODULE_DEPENDENCIES.get(stage, [])

    def can_run_stage(self, pipeline_id: int, stage: str) -> tuple[bool, list[str]]:
        """Check if a stage can run (dependencies satisfied)."""
        with self.db.session_factory() as session:
            pipeline = session.query(IntelPipeline).filter(
                IntelPipeline.id == pipeline_id
            ).first()
            if not pipeline:
                return False, ["Pipeline not found"]
            
            completed = set(json.loads(pipeline.completed_stages) if pipeline.completed_stages else [])
            dependencies = self.MODULE_DEPENDENCIES.get(stage, [])
            missing = [d for d in dependencies if d not in completed]
            
            return len(missing) == 0, missing

    def execute_pipeline(self, pipeline_id: int, executor: Callable) -> dict:
        """Execute a pipeline with a custom executor function for each stage.
        
        Args:
            pipeline_id: Pipeline to execute
            executor: Function(stage_name, stage_data) -> dict (stage output)
            
        Returns:
            Final pipeline state
        """
        self.start_pipeline(pipeline_id)
        
        while True:
            pipeline = self.get_pipeline(pipeline_id)
            if not pipeline:
                return {"error": "Pipeline not found"}
            
            if pipeline["status"] == "completed":
                break
            if pipeline["status"] == "paused":
                break
            
            current_stage = pipeline["current_stage"]
            if not current_stage:
                break
            
            # Check dependencies
            can_run, missing = self.can_run_stage(pipeline_id, current_stage)
            if not can_run:
                return {
                    "error": f"Dependencies not met for stage {current_stage}",
                    "missing_dependencies": missing
                }
            
            # Execute stage
            try:
                stage_output = executor(current_stage, pipeline["stage_data"].get(current_stage, {}))
                self.advance_stage(pipeline_id, stage_output)
            except Exception as e:
                # Mark pipeline as failed
                with self.db.session_factory() as session:
                    pipeline_obj = session.query(IntelPipeline).filter(
                        IntelPipeline.id == pipeline_id
                    ).first()
                    if pipeline_obj:
                        pipeline_obj.status = "failed"
                        pipeline_obj.error = str(e)
                        pipeline_obj.updated_at = _now()
                        session.commit()
                return {"error": str(e), "failed_stage": current_stage}
        
        result = self.get_pipeline(pipeline_id)
        return result if result is not None else {}


@dataclass
class ContextualCorrelationEngine:
    """Correlation layer that combines information from every module to create contextual relationships."""
    db: Database
    program_id: int
    graph: KnowledgeGraph
    normalizer: ModuleNormalizer
    reasoning: ReasoningEngine
    events: EventSystem
    
    def build_contextual_correlations(self) -> dict:
        """Build correlations across all module types."""
        correlations: dict[str, list] = {
            "auth_user_management": [],
            "frontend_backend_api": [],
            "technology_risk_areas": [],
            "sensitive_functionality_clusters": [],
            "data_flow_paths": [],
            "auth_boundary_violations": []
        }
        
        # Get all assets by type
        all_assets = {}
        asset_types = ["endpoint", "api_endpoint", "auth", "technology", "js_file", "page", "form", "finding", "service", "port"]
        for atype in asset_types:
            all_assets[atype] = self.graph.get_assets_by_type(atype)
        
        relationships = self.reasoning._build_asset_relationship_map()
        
        # 1. Auth + User Management Correlations
        correlations["auth_user_management"] = self._correlate_auth_user(
            all_assets.get("auth", []), all_assets.get("endpoint", []), relationships
        )
        
        # 2. Frontend-Backend API Correlations
        correlations["frontend_backend_api"] = self._correlate_frontend_backend(
            all_assets.get("js_file", []), all_assets.get("api_endpoint", []), all_assets.get("endpoint", []), relationships
        )
        
        # 3. Technology Risk Correlations
        correlations["technology_risk_areas"] = self._correlate_technology_risks(
            all_assets.get("technology", []), all_assets.get("endpoint", []), relationships
        )
        
        # 4. Sensitive Functionality Clusters
        correlations["sensitive_functionality_clusters"] = self._correlate_sensitive_clusters(
            all_assets.get("endpoint", []), all_assets.get("finding", []), relationships
        )
        
        # 5. Data Flow Paths
        correlations["data_flow_paths"] = self._correlate_data_flows(
            all_assets.get("api_endpoint", []), all_assets.get("endpoint", []), relationships
        )
        
        # 6. Auth Boundary Violations (public endpoints accessing sensitive data)
        correlations["auth_boundary_violations"] = self._correlate_auth_boundaries(
            all_assets.get("endpoint", []), all_assets.get("auth", []), relationships
        )
        
        # Store correlations as events
        for corr_type, items in correlations.items():
            if items:
                self.events.emit_event(
                    event_type="contextual_correlation",
                    title=f"Contextual Correlation: {corr_type}",
                    description=f"Found {len(items)} correlations of type {corr_type}",
                    source_module="contextual_correlation",
                    confidence=80,
                    possible_impact="May indicate high-value investigation areas",
                    metadata={"correlation_type": corr_type, "count": len(items), "items": items[:5]}
                )
        
        return correlations
    
    def _correlate_auth_user(self, auth_assets: list, endpoints: list, relationships: dict) -> list[dict]:
        """Correlate authentication assets with user management endpoints."""
        correlations = []
        auth_ids = {a["id"] for a in auth_assets}
        user_endpoints = [e for e in endpoints if any(kw in str(e.get("value", "")).lower() 
                            for kw in ["user", "account", "profile", "password", "register", "signup"])]
        
        for ue in user_endpoints:
            ue_rels = relationships.get(ue["id"], [])
            connected_auth = [r for r in ue_rels if r["target"] in auth_ids]
            if connected_auth:
                correlations.append({
                    "user_endpoint": ue.get("value"),
                    "connected_auth": len(connected_auth),
                    "relationship_types": [r["type"] for r in connected_auth],
                    "confidence": min(70 + len(connected_auth) * 5, 95)
                })
        return correlations
    
    def _correlate_frontend_backend(self, js_assets: list, api_assets: list, endpoints: list, relationships: dict) -> list[dict]:
        """Correlate frontend JS with backend API endpoints."""
        correlations = []
        state_changing_apis = [a for a in api_assets if a.get("metadata", {}).get("method") in ["POST", "PUT", "PATCH", "DELETE"]]
        
        for js in js_assets:
            js_rels = relationships.get(js["id"], [])
            connected_apis = [r for r in js_rels if r["target"] in {a["id"] for a in state_changing_apis}]
            if connected_apis:
                correlations.append({
                    "frontend": js.get("value"),
                    "connected_apis": len(connected_apis),
                    "api_methods": [api_assets[r["target"]].get("metadata", {}).get("method") for r in connected_apis if r["target"] < len(api_assets)],
                    "confidence": min(75 + len(connected_apis) * 3, 95)
                })
        return correlations
    
    def _correlate_technology_risks(self, tech_assets: list, endpoints: list, relationships: dict) -> list[dict]:
        """Correlate technologies with risk patterns."""
        correlations = []
        risk_patterns = {
            "jwt": ["algorithm-confusion", "key-confusion", "token-validation-bypass"],
            "oauth": ["redirect-uri-validation", "pkce-missing", "scope-validation"],
            "saml": ["xml-signature-wrapping", "assertion-replay"],
            "graphql": ["introspection-enabled", "batch-attacks", "field-authorization"],
            "redis": ["unauthenticated-access", "command-injection"],
            "mongodb": ["nosql-injection", "auth-bypass"],
            "elasticsearch": ["script-injection", "unauthorized-access"],
            "express": ["middleware-bypass", "route-handling"],
            "django": ["admin-exposure", "orm-injection"],
            "spring": ["deserialization", "actuator-exposure"],
            "laravel": ["debug-mode", "mass-assignment"]
        }
        
        for tech in tech_assets:
            tech_name = str(tech.get("label", "")).lower()
            matched_risks = []
            for pattern, risks in risk_patterns.items():
                if pattern in tech_name:
                    matched_risks.extend(risks)
            
            if matched_risks:
                tech_rels = relationships.get(tech["id"], [])
                connected_endpoints = [r for r in tech_rels if r["target"] in {e["id"] for e in endpoints}]
                
                correlations.append({
                    "technology": tech.get("label"),
                    "risk_patterns": matched_risks,
                    "connected_endpoints": len(connected_endpoints),
                    "confidence": 80
                })
        return correlations
    
    def _correlate_sensitive_clusters(self, endpoints: list, findings: list, relationships: dict) -> list[dict]:
        """Find clusters of sensitive functionality."""
        correlations = []
        sensitive_keywords = ["admin", "payment", "billing", "upload", "file", "export", "report", "settings", "config", "webhook", "callback", "oauth", "sso", "token", "secret", "key", "credential"]
        finding_ids = {f["id"] for f in findings}
        
        for ep in endpoints:
            value = str(ep.get("value", "")).lower()
            matched = [kw for kw in sensitive_keywords if kw in value]
            if matched:
                ep_rels = relationships.get(ep["id"], [])
                connected_findings = [r for r in ep_rels if r["target"] in finding_ids]
                connected_sensitive = [r for r in ep_rels if any(kw in str(self._get_asset_value(r["target"])).lower() for kw in sensitive_keywords)]
                
                if connected_findings or len(connected_sensitive) > 2:
                    correlations.append({
                        "endpoint": ep.get("value"),
                        "sensitive_keywords": matched,
                        "connected_findings": len(connected_findings),
                        "connected_sensitive": len(connected_sensitive),
                        "cluster_score": len(matched) * 5 + len(connected_findings) * 10 + len(connected_sensitive) * 3,
                        "confidence": min(60 + len(connected_findings) * 5 + len(connected_sensitive) * 2, 95)
                    })
        
        correlations.sort(key=lambda x: x["cluster_score"], reverse=True)
        return correlations[:20]
    
    def _get_asset_value(self, asset_id: int) -> str:
        """Get asset value by ID."""
        with self.db.session_factory() as session:
            asset = session.query(IntelAsset).filter(IntelAsset.id == asset_id).first()
            return asset.value if asset else ""
    
    def _correlate_data_flows(self, api_assets: list, endpoints: list, relationships: dict) -> list[dict]:
        """Correlate data flows from API to backend."""
        correlations = []
        endpoint_ids = {e["id"] for e in endpoints}
        
        for api in api_assets:
            api_rels = relationships.get(api["id"], [])
            connected_endpoints = [r for r in api_rels if r["target"] in endpoint_ids]
            if connected_endpoints:
                correlations.append({
                    "api_endpoint": api.get("value"),
                    "method": api.get("metadata", {}).get("method", "UNKNOWN"),
                    "connected_components": len(connected_endpoints),
                    "flow_types": [r["type"] for r in connected_endpoints],
                    "confidence": 75
                })
        return correlations
    
    def _correlate_auth_boundaries(self, endpoints: list, auth_assets: list, relationships: dict) -> list[dict]:
        """Find potential auth boundary violations."""
        correlations = []
        auth_ids = {a["id"] for a in auth_assets}
        sensitive_keywords = ["admin", "payment", "billing", "user", "account", "profile", "settings", "config", "secret", "key", "token"]
        
        for ep in endpoints:
            value = str(ep.get("value", "")).lower()
            is_sensitive = any(kw in value for kw in sensitive_keywords)
            ep_rels = relationships.get(ep["id"], [])
            connected_to_auth = any(r["target"] in auth_ids for r in ep_rels)
            
            # Sensitive endpoint NOT connected to auth = potential violation
            if is_sensitive and not connected_to_auth:
                correlations.append({
                    "endpoint": ep.get("value"),
                    "sensitive_keywords": [kw for kw in sensitive_keywords if kw in value],
                    "issue": "sensitive_endpoint_without_auth_connection",
                    "severity": "high",
                    "confidence": 85
                })
            # Public endpoint (no auth) with state-changing method = potential issue
            elif not connected_to_auth and ep.get("metadata", {}).get("method") in ["POST", "PUT", "PATCH", "DELETE"]:
                correlations.append({
                    "endpoint": ep.get("value"),
                    "method": ep.get("metadata", {}).get("method"),
                    "issue": "state_changing_endpoint_without_auth",
                    "severity": "medium",
                    "confidence": 70
                })
        
        return correlations


@dataclass
class IntelligenceMemory:
    """Historical intelligence memory for cross-assessment learning."""
    db: Database
    program_id: int
    
    def compare_with_previous(self, current_snapshot_id: int, previous_snapshot_id: int | None = None) -> dict:
        """Compare current state with previous assessment."""
        if previous_snapshot_id is None:
            # Get the snapshot before current
            snapshots = self.list_snapshots()
            prev = None
            for s in snapshots:
                if s["id"] < current_snapshot_id:
                    prev = s
                    break
            if not prev:
                return {"error": "No previous snapshot found"}
            previous_snapshot_id = prev["id"]
        
        # Get changes between snapshots
        changes = self._get_snapshot_changes(previous_snapshot_id, current_snapshot_id)
        
        # Categorize changes
        categorized: dict[str, list] = {
            "new_assets": [],
            "removed_assets": [],
            "modified_assets": [],
            "new_findings": [],
            "new_relationships": [],
            "new_technologies": [],
            "new_endpoints": [],
            "risk_changes": []
        }
        
        for change in changes:
            if change["change_type"] == "added":
                if change["entity_type"] == "asset":
                    categorized["new_assets"].append(change)
                    if "endpoint" in str(change.get("metadata", {})):
                        categorized["new_endpoints"].append(change)
                    if "technology" in str(change.get("metadata", {})):
                        categorized["new_technologies"].append(change)
                elif change["entity_type"] == "finding":
                    categorized["new_findings"].append(change)
                elif change["entity_type"] == "relationship":
                    categorized["new_relationships"].append(change)
            elif change["change_type"] == "removed":
                if change["entity_type"] == "asset":
                    categorized["removed_assets"].append(change)
            elif change["change_type"] == "modified":
                categorized["modified_assets"].append(change)
        
        # Generate summary
        summary = {
            "comparison": f"Snapshot {previous_snapshot_id} -> {current_snapshot_id}",
            "total_changes": len(changes),
            "new_endpoints": len(categorized["new_endpoints"]),
            "new_technologies": len(categorized["new_technologies"]),
            "new_findings": len(categorized["new_findings"]),
            "removed_assets": len(categorized["removed_assets"]),
            "modified_assets": len(categorized["modified_assets"]),
            "new_relationships": len(categorized["new_relationships"])
        }
        
        # Highlight significant changes
        highlights = []
        if categorized["new_endpoints"]:
            auth_related = [c for c in categorized["new_endpoints"] if any(kw in str(c.get("metadata", {})).lower() for kw in ["auth", "user", "admin", "payment"])]
            if auth_related:
                highlights.append(f"{len(auth_related)} new authentication-related endpoints")
        
        if categorized["new_technologies"]:
            highlights.append(f"{len(categorized['new_technologies'])} new technologies detected")
        
        if categorized["new_findings"]:
            high_sev = [c for c in categorized["new_findings"] if c.get("severity") in ["high", "critical"]]
            if high_sev:
                highlights.append(f"{len(high_sev)} new high/critical findings")
        
        return {
            "summary": summary,
            "highlights": highlights,
            "categorized_changes": categorized,
            "previous_snapshot_id": previous_snapshot_id,
            "current_snapshot_id": current_snapshot_id
        }

    def compare_programs(self, other_program_id: int) -> dict:
        """Compare intelligence data across two programs."""
        with self.db.session_factory() as session:
            # Get assets from both programs
            my_assets = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id
            ).all()
            
            other_assets = session.query(IntelAsset).filter(
                IntelAsset.program_id == other_program_id
            ).all()
            
            my_normalized = {normalize_asset(a.value): a for a in my_assets}
            other_normalized = {normalize_asset(a.value): a for a in other_assets}
            
            all_keys = set(my_normalized.keys()) | set(other_normalized.keys())
            
            common = []
            only_in_self = []
            only_in_other = []
            
            for key in all_keys:
                in_self = key in my_normalized
                in_other = key in other_normalized
                if in_self and in_other:
                    common.append({
                        "normalized_value": key,
                        "self_asset": my_normalized[key].asset_type,
                        "other_asset": other_normalized[key].asset_type,
                        "self_confidence": my_normalized[key].confidence,
                        "other_confidence": other_normalized[key].confidence,
                    })
                elif in_self:
                    only_in_self.append({
                        "normalized_value": key,
                        "asset_type": my_normalized[key].asset_type,
                        "confidence": my_normalized[key].confidence,
                    })
                else:
                    only_in_other.append({
                        "normalized_value": key,
                        "asset_type": other_normalized[key].asset_type,
                        "confidence": other_normalized[key].confidence,
                    })
            
            # Get findings comparison
            from scanner.core.db import Finding
            my_findings = session.query(Finding).filter(Finding.program_id == self.program_id).all()
            other_findings = session.query(Finding).filter(Finding.program_id == other_program_id).all()
            
            return {
                "program_a": self.program_id,
                "program_b": other_program_id,
                "assets": {
                    "common_count": len(common),
                    "only_in_a_count": len(only_in_self),
                    "only_in_b_count": len(only_in_other),
                    "common": common[:50],
                    "only_in_a": only_in_self[:50],
                    "only_in_b": only_in_other[:50],
                },
                "findings": {
                    "program_a_count": len(my_findings),
                    "program_b_count": len(other_findings),
                    "program_a_severity": self._severity_counts(my_findings),
                    "program_b_severity": self._severity_counts(other_findings),
                },
                "summary": {
                    "overlap_percentage": round(len(common) / max(len(all_keys), 1) * 100, 1),
                    "unique_to_a": len(only_in_self),
                    "unique_to_b": len(only_in_other),
                }
            }

    def _severity_counts(self, findings) -> dict:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.severity.lower() if f.severity else "info"
            if sev in counts:
                counts[sev] += 1
            else:
                counts["info"] += 1
        return counts
    
    def _get_snapshot_changes(self, from_snapshot: int, to_snapshot: int) -> list[dict]:
        """Get changes between two snapshots."""
        with self.db.session_factory() as session:
            changes = session.query(IntelChange).filter(
                IntelChange.program_id == self.program_id,
                IntelChange.snapshot_id.in_([from_snapshot, to_snapshot])
            ).all()
            return [
                {
                    "id": c.id,
                    "entity_type": "intel_change",
                    "entity_id": c.asset_id,
                    "change_type": c.change_type,
                    "metadata": _load_meta(c),
                    "created_at": c.created_at
                }
                for c in changes
            ]
    
    def list_snapshots(self) -> list[dict]:
        """List all snapshots for this program."""
        with self.db.session_factory() as session:
            snapshots = session.query(IntelSnapshot).filter(
                IntelSnapshot.program_id == self.program_id
            ).order_by(IntelSnapshot.created_at.desc()).all()
            return [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "asset_count": s.asset_count,
                    "relationship_count": s.relationship_count,
                    "finding_count": s.finding_count,
                    "created_at": s.created_at
                }
                for s in snapshots
            ]
    
    def get_assessment_timeline(self) -> list[dict]:
        """Get timeline of all assessments for this program."""
        snapshots = self.list_snapshots()
        timeline = []
        for i, snap in enumerate(snapshots):
            entry = {
                "snapshot_id": snap["id"],
                "date": snap["created_at"],
                "label": snap["label"],
                "stats": {
                    "assets": snap["asset_count"],
                    "relationships": snap["relationship_count"],
                    "findings": snap["finding_count"]
                }
            }
            if i < len(snapshots) - 1:
                prev = snapshots[i + 1]
                entry["changes_from_previous"] = {
                    "assets": snap["asset_count"] - prev["asset_count"],
                    "relationships": snap["relationship_count"] - prev["relationship_count"],
                    "findings": snap["finding_count"] - prev["finding_count"]
                }
            timeline.append(entry)
        return timeline


@dataclass
class IntelligenceReportGenerator:
    """Generates final intelligence output in researcher-style format."""
    db: Database
    program_id: int
    graph: KnowledgeGraph
    reasoning: ReasoningEngine
    correlation: ContextualCorrelationEngine
    memory: IntelligenceMemory
    scorer: IntelligenceScorer
    change_detector: ChangeDetector
    
    
    def _generate_executive_summary(self, app_understanding: dict, priorities: list, hypotheses: list, 
                                    correlations: dict, scores: list, comparison: dict | None) -> str:
        """Generate executive summary text."""
        stats = app_understanding.get("statistics", {})
        total_areas = sum(len(v) for v in app_understanding.get("areas", {}).values())
        high_priority = len([p for p in priorities if p["priority_score"] >= 70])
        
        summary = f"Intelligence Assessment for Program {self.program_id}\n"
        summary += f"Generated: {_now()}\n\n"
        summary += f"Application Overview: {stats.get('total_endpoints', 0)} endpoints, "
        summary += f"{stats.get('total_findings', 0)} findings, "
        summary += f"{stats.get('auth_assets', 0)} auth components, "
        summary += f"{stats.get('api_endpoints', 0)} API endpoints across {total_areas} functional areas.\n\n"
        
        summary += f"Investigation Priorities: {high_priority} high-priority areas identified. "
        summary += f"{len(hypotheses)} investigation hypotheses generated from contextual analysis.\n\n"
        
        if comparison:
            summary += f"Changes Since Last Assessment: {comparison.get('summary', {}).get('total_changes', 0)} total changes. "
            if comparison.get("highlights"):
                summary += "Key changes: " + "; ".join(comparison["highlights"]) + ".\n\n"
        
        # Top risk areas
        top_risks = scores[:3] if scores else []
        if top_risks:
            summary += "Top Risk Assets: "
            summary += ", ".join([f"{r['asset_value']} (score: {r['total']:.2f})" for r in top_risks]) + ".\n\n"
        
        return summary
    
    def _generate_relationship_summary(self) -> dict:
        """Generate summary of asset relationships."""
        relationships = self.reasoning._build_asset_relationship_map()
        total_rels = sum(len(v) for v in relationships.values())
        rel_types: dict[str, int] = {}
        for rels in relationships.values():
            for r in rels:
                rel_types[r["type"]] = rel_types.get(r["type"], 0) + 1
        
        # Find most connected assets
        asset_connections = {aid: len(rels) for aid, rels in relationships.items()}
        top_connected = sorted(asset_connections.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return {
            "total_relationships": total_rels,
            "connected_assets": len(relationships),
            "relationship_types": rel_types,
            "most_connected_assets": [
                {"asset_id": aid, "connections": count} for aid, count in top_connected
            ]
        }
    
    def _generate_important_areas(self, priorities: list, correlations: dict) -> list[dict]:
        """Generate important areas with context."""
        areas = []
        
        for p in priorities[:10]:
            area = {
                "asset": p["asset_value"],
                "type": p["asset_type"],
                "priority_score": p["priority_score"],
                "key_factors": p["factors"],
                "relationships": p["relationship_count"],
                "connected_findings": p["connected_findings"],
                "requires_auth": p["requires_auth"]
            }
            
            # Add correlation context
            for corr_type, items in correlations.items():
                for item in items:
                    if item.get("endpoint") == p["asset_value"] or item.get("user_endpoint") == p["asset_value"] or item.get("api_endpoint") == p["asset_value"]:
                        area[f"correlation_{corr_type}"] = item
            
            areas.append(area)
        
        return areas
    
    def _generate_evidence_summary(self) -> dict:
        """Generate evidence summary."""
        with self.db.session_factory() as session:
            evidence = session.query(EvidenceRecord).filter(
                EvidenceRecord.program_id == self.program_id
            ).all()
            
            evidence_by_type: dict[str, int] = {}
            for e in evidence:
                evidence_by_type[e.evidence_type] = evidence_by_type.get(e.evidence_type, 0) + 1
            
            return {
                "total_evidence": len(evidence),
                "by_type": evidence_by_type,
                "linked_to_findings": sum(1 for e in evidence if e.finding_id),
                "linked_to_assets": sum(1 for e in evidence if e.asset_id)
            }
    
    def _generate_changes_summary(self, timeline: list, comparison: dict | None) -> dict:
        """Generate changes over time summary."""
        summary = {
            "assessment_timeline": timeline,
            "current_vs_previous": comparison
        }
        
        if timeline and len(timeline) > 1:
            latest = timeline[0]
            previous = timeline[1]
            summary["trend"] = {
                "assets": latest["stats"]["assets"] - previous["stats"]["assets"],
                "relationships": latest["stats"]["relationships"] - previous["stats"]["relationships"],
                "findings": latest["stats"]["findings"] - previous["stats"]["findings"]
            }
        
        return summary
    
    def _generate_security_summary(self, scores: list, hypotheses: list, correlations: dict) -> dict:
        """Generate security assessment summary."""
        high_risk = len([s for s in scores if s["total"] >= 70])
        medium_risk = len([s for s in scores if 40 <= s["total"] < 70])
        low_risk = len([s for s in scores if s["total"] < 40])
        
        auth_correlations = len(correlations.get("auth_user_management", []))
        boundary_violations = len(correlations.get("auth_boundary_violations", []))
        tech_risks = len(correlations.get("technology_risk_areas", []))
        
        return {
            "risk_distribution": {
                "high": high_risk,
                "medium": medium_risk,
                "low": low_risk
            },
            "auth_related_correlations": auth_correlations,
            "auth_boundary_violations": boundary_violations,
            "technology_risk_areas": tech_risks,
            "investigation_hypotheses": len(hypotheses),
            "overall_posture": "high_risk" if high_risk > 5 or boundary_violations > 0 else "moderate_risk" if high_risk > 0 or medium_risk > 10 else "low_risk"
        }
    
    def _generate_recommendations(self, priorities: list, hypotheses: list, correlations: dict) -> list[dict]:
        """Generate actionable recommendations."""
        recommendations = []
        
        # High priority areas
        for p in priorities[:5]:
            if p["priority_score"] >= 70:
                recommendations.append({
                    "priority": "high",
                    "area": p["asset_value"],
                    "action": f"Deep investigation of {p['asset_value']} - {', '.join(p['factors'])}",
                    "reasoning": f"Priority score {p['priority_score']}: high connectivity ({p['relationship_count']}), "
                                f"{p['connected_findings']} connected findings, auth required: {p['requires_auth']}"
                })
        
        # Auth boundary violations
        for v in correlations.get("auth_boundary_violations", [])[:3]:
            recommendations.append({
                "priority": "critical" if v["severity"] == "high" else "high",
                "area": v["endpoint"],
                "action": f"Verify authentication on {v['endpoint']} - {v['issue']}",
                "reasoning": f"Sensitive endpoint ({', '.join(v.get('sensitive_keywords', []))}) "
                            f"appears accessible without authentication connection"
            })
        
        # Technology risks
        for t in correlations.get("technology_risk_areas", [])[:3]:
            recommendations.append({
                "priority": "medium",
                "area": t["technology"],
                "action": f"Review {t['technology']} configuration for: {', '.join(t['risk_patterns'])}",
                "reasoning": f"Technology has known risk patterns with {t['connected_endpoints']} connected endpoints"
            })
        
        # Sensitive clusters
        for c in correlations.get("sensitive_functionality_clusters", [])[:3]:
            recommendations.append({
                "priority": "high",
                "area": c["endpoint"],
                "action": f"Comprehensive review of {c['endpoint']} - sensitive functionality cluster",
                "reasoning": f"Cluster score {c['cluster_score']}: {c['connected_findings']} findings, "
                            f"{c['connected_sensitive']} connected sensitive components"
            })
        
        return recommendations
    
    def _generate_technology_overview(self) -> dict:
        """Generate technology stack overview."""
        with self.db.session_factory() as session:
            tech_assets = session.query(IntelAsset).filter(
                IntelAsset.program_id == self.program_id,
                IntelAsset.asset_type == "technology"
            ).all()
            
            technologies = []
            for t in tech_assets:
                metadata = _load_meta(t)
                version = metadata.get("version", "")
                category = metadata.get("category", "")
                
                # Check for known vulnerabilities
                kb = SecurityKnowledgeBase()
                tech_risk = kb.assess_technology_risk(t.value, version)
                
                technologies.append({
                    "name": t.value,
                    "version": version,
                    "category": category,
                    "criticality": t.criticality,
                    "confidence": t.confidence,
                    "source_module": t.source_module,
                    "risk_assessment": tech_risk,
                    "config_issues": kb.get_config_issues(t.value),
                })
            
            return {
                "total_technologies": len(technologies),
                "technologies": technologies,
                "by_category": self._group_by_category(technologies),
            }
    
    def _group_by_category(self, technologies: list[dict]) -> dict:
        """Group technologies by category."""
        by_cat: dict[str, list[dict]] = {}
        for t in technologies:
            cat = t.get("category", "unknown")
            if cat not in by_cat:
                by_cat[cat] = []
            by_cat[cat].append(t)
        return by_cat
    
    def _generate_research_notes_summary(self) -> dict:
        """Generate research notes summary."""
        with self.db.session_factory() as session:
            notes = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id
            ).all()
            
            notes_by_type: dict[str, int] = {}
            notes_by_status: dict[str, int] = {}
            notes_by_priority: dict[str, int] = {}
            
            for n in notes:
                notes_by_type[n.note_type] = notes_by_type.get(n.note_type, 0) + 1
                notes_by_status[n.status] = notes_by_status.get(n.status, 0) + 1
                notes_by_priority[n.priority] = notes_by_priority.get(n.priority, 0) + 1
            
            # Get notes with evidence/reasoning
            with_evidence = sum(1 for n in notes if n.evidence_ids and json.loads(n.evidence_ids))
            with_reasoning = sum(1 for n in notes if n.reasoning_ids and json.loads(n.reasoning_ids))
            
            return {
                "total_notes": len(notes),
                "by_type": notes_by_type,
                "by_status": notes_by_status,
                "by_priority": notes_by_priority,
                "notes_with_evidence": with_evidence,
                "notes_with_reasoning": with_reasoning,
                "recent_notes": [
                    {
                        "id": n.id,
                        "type": n.note_type,
                        "title": n.title,
                        "status": n.status,
                        "priority": n.priority,
                        "created_at": n.created_at,
                    }
                    for n in sorted(notes, key=lambda x: x.created_at, reverse=True)[:10]
                ]
            }
    
    def generate_full_report(self) -> dict:
        """Generate comprehensive intelligence report."""
        # Gather all data
        app_understanding = self.reasoning.build_application_understanding()
        priorities = self.reasoning.prioritize_investigations(15)
        hypotheses = self.reasoning.generate_hypotheses_from_context()
        correlations = self.correlation.build_contextual_correlations()
        scores = self.scorer.score_all_assets()
        timeline = self.memory.get_assessment_timeline()
        
        # Get latest snapshot comparison
        snapshots = self.change_detector.list_snapshots()
        latest_comparison = None
        if len(snapshots) >= 2:
            latest_comparison = self.memory.compare_with_previous(snapshots[0]["id"], snapshots[1]["id"])
        
        # Build report sections
        return {
            "report_metadata": {
                "program_id": self.program_id,
                "generated_at": _now(),
                "report_version": "2.0",
                "type": "intelligence_assessment"
            },
            "executive_summary": self._generate_executive_summary(
                app_understanding, priorities, hypotheses, correlations, scores, latest_comparison
            ),
            "application_understanding": app_understanding,
            "technology_overview": self._generate_technology_overview(),
            "asset_relationships": self._generate_relationship_summary(),
            "important_areas": self._generate_important_areas(priorities, correlations),
            "evidence_and_findings": self._generate_evidence_summary(),
            "changes_over_time": self._generate_changes_summary(timeline, latest_comparison),
            "investigation_priorities": priorities,
            "security_assessment_summary": self._generate_security_summary(scores, hypotheses, correlations),
            "research_notes": self._generate_research_notes_summary(),
            "recommendations": self._generate_recommendations(priorities, hypotheses, correlations)
        }
    
    def export_report(self, format: str = "json") -> dict | str:
        """Export report in specified format."""
        report = self.generate_full_report()
        
        if format == "json":
            return report
        elif format == "markdown":
            return self._export_markdown(report)
        elif format == "html":
            return self._export_html(report)
        else:
            return report
    
    def _export_markdown(self, report: dict) -> str:
        """Export report as Markdown."""
        lines = []
        lines.append("# Intelligence Assessment Report")
        lines.append(f"**Program ID:** {report['report_metadata']['program_id']}")
        lines.append(f"**Generated:** {report['report_metadata']['generated_at']}")
        lines.append(f"**Version:** {report['report_metadata']['report_version']}")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary")
        lines.append(report["executive_summary"])
        lines.append("")
        
        # Application Understanding
        lines.append("## Application Understanding")
        app = report["application_understanding"]
        stats = app.get("statistics", {})
        lines.append(f"- **Total Endpoints:** {stats.get('total_endpoints', 0)}")
        lines.append(f"- **Total Findings:** {stats.get('total_findings', 0)}")
        lines.append(f"- **Auth Components:** {stats.get('auth_assets', 0)}")
        lines.append(f"- **API Endpoints:** {stats.get('api_endpoints', 0)}")
        lines.append("")
        
        # Technology Overview
        lines.append("## Technology Overview")
        tech = report["technology_overview"]
        lines.append(f"**Total Technologies:** {tech['total_technologies']}")
        for cat, techs in tech.get("by_category", {}).items():
            lines.append(f"### {cat.capitalize()}")
            for t in techs:
                risk = t.get("risk_assessment", {})
                lines.append(f"- **{t['name']}** {t.get('version', '')} - Risk: {risk.get('max_severity', 'unknown')}")
        lines.append("")
        
        # Asset Relationships
        lines.append("## Asset Relationships")
        rels = report["asset_relationships"]
        lines.append(f"- **Total Relationships:** {rels['total_relationships']}")
        lines.append(f"- **Connected Assets:** {rels['connected_assets']}")
        lines.append("")
        
        # Important Areas
        lines.append("## Important Areas")
        for area in report["important_areas"][:10]:
            lines.append(f"- **{area['asset']}** ({area['type']}) - Priority: {area['priority_score']}")
            lines.append(f"  - Factors: {', '.join(area['key_factors'])}")
            lines.append(f"  - Relationships: {area['relationships']}")
            lines.append(f"  - Connected Findings: {area['connected_findings']}")
        lines.append("")
        
        # Evidence & Findings
        lines.append("## Evidence & Findings")
        evidence = report["evidence_and_findings"]
        lines.append(f"- **Total Evidence:** {evidence['total_evidence']}")
        for etype, count in evidence.get("by_type", {}).items():
            lines.append(f"  - {etype}: {count}")
        lines.append("")
        
        # Security Assessment
        lines.append("## Security Assessment Summary")
        sec = report["security_assessment_summary"]
        dist = sec["risk_distribution"]
        lines.append(f"- **Overall Posture:** {sec['overall_posture']}")
        lines.append(f"- **High Risk Assets:** {dist['high']}")
        lines.append(f"- **Medium Risk Assets:** {dist['medium']}")
        lines.append(f"- **Low Risk Assets:** {dist['low']}")
        lines.append(f"- **Auth Boundary Violations:** {sec['auth_boundary_violations']}")
        lines.append(f"- **Technology Risk Areas:** {sec['technology_risk_areas']}")
        lines.append("")
        
        # Research Notes
        lines.append("## Research Notes")
        notes = report["research_notes"]
        lines.append(f"- **Total Notes:** {notes['total_notes']}")
        for ntype, count in notes.get("by_type", {}).items():
            lines.append(f"  - {ntype}: {count}")
        lines.append("")
        
        # Recommendations
        lines.append("## Recommendations")
        for rec in report["recommendations"][:10]:
            lines.append(f"### [{rec['priority'].upper()}] {rec['area']}")
            lines.append(f"**Action:** {rec['action']}")
            lines.append(f"**Reasoning:** {rec['reasoning']}")
            lines.append("")
        
        return "\n".join(lines)
    
    def _export_html(self, report: dict) -> str:
        """Export report as HTML."""
        md = self._export_markdown(report)
        # Simple markdown to HTML conversion
        html = md.replace("\n", "<br>")
        html = html.replace("# ", "<h1>").replace("## ", "<h2>").replace("### ", "<h3>")
        html = html.replace("**", "<strong>").replace("**", "</strong>")
        html = html.replace("- ", "<li>").replace("\n<li>", "</li><li>")
        return f"<html><body>{html}</body></html>"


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
    _correlation: ContextualCorrelationEngine | None = field(default=None, init=False)
    _memory: IntelligenceMemory | None = field(default=None, init=False)
    _report: IntelligenceReportGenerator | None = field(default=None, init=False)
    _confidence_scorer: ConfidenceScorer | None = field(default=None, init=False)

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
    def confidence_scorer(self) -> ConfidenceScorer:
        if self._confidence_scorer is None:
            self._confidence_scorer = ConfidenceScorer(self.db, self.program_id, self.graph, self.evidence)
        return self._confidence_scorer

    @property
    def pipeline(self) -> PipelineManager:
        if self._pipeline is None:
            self._pipeline = PipelineManager(self.db, self.program_id)
        return self._pipeline

    @property
    def correlation(self) -> ContextualCorrelationEngine:
        if self._correlation is None:
            self._correlation = ContextualCorrelationEngine(self.db, self.program_id, self.graph, self.normalizer, self.reasoning, self.events)
        return self._correlation

    @property
    def memory(self) -> IntelligenceMemory:
        if self._memory is None:
            self._memory = IntelligenceMemory(self.db, self.program_id)
        return self._memory

    @property
    def report(self) -> IntelligenceReportGenerator:
        if self._report is None:
            self._report = IntelligenceReportGenerator(
                self.db, self.program_id, self.graph, self.reasoning, 
                self.correlation, self.memory, self.scorer, self.change_detector
            )
        return self._report
    def ingest_module_output(self, module: str, output: ModuleOutput) -> dict:
        """Ingest output from a security module into intelligence layer."""
        record_ids = []
        for finding in output.findings:
            record_id = self.normalizer.normalize_security_finding(finding, source=module)
            record_ids.append(record_id)

            # Correlate finding
            self.correlator.correlate_finding(record_id, {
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

    def export_bundle(self, include_evidence: bool = True, include_reasoning: bool = True) -> dict:
        """Export complete intelligence bundle for a program."""
        summary = self.get_intelligence_summary()
        graph = self.graph.export("json")
        
        bundle = {
            "program_id": self.program_id,
            "exported_at": _now(),
            "version": "1.0",
            "summary": summary,
            "graph": graph,
        }
        
        if include_evidence:
            bundle["evidence"] = self.evidence.search_evidence(query="", limit=1000)
            
        if include_reasoning:
            bundle["reasoning"] = self.reasoning.get_reasoning()
            
        # Include knowledge base entries
        with self.db.session_factory() as session:
            from scanner.core.db import IntelRecord
            kb_entries = session.query(IntelRecord).filter(
                IntelRecord.program_id == self.program_id
            ).all()
            bundle["knowledge_base"] = [
                {
                    "id": e.id,
                    "category": e.record_type,
                    "name": e.title,
                    "description": e.description,
                    "confidence": e.confidence,
                    "source_module": e.source_module,
                    "metadata": _load_meta(e),
                    "created_at": e.created_at,
                }
                for e in kb_entries
            ]
            
        # Include research notes
        with self.db.session_factory() as session:
            from scanner.core.db import IntelResearchNote
            notes = session.query(IntelResearchNote).filter(
                IntelResearchNote.program_id == self.program_id
            ).all()
            bundle["research_notes"] = [
                {
                    "id": n.id,
                    "type": n.note_type,
                    "title": n.title,
                    "body": n.body,
                    "status": n.status,
                    "priority": n.priority,
                    "evidence_ids": json.loads(n.evidence_ids) if n.evidence_ids else [],
                    "reasoning_ids": json.loads(n.reasoning_ids) if n.reasoning_ids else [],
                    "created_at": n.created_at,
                }
                for n in notes
            ]
            
        return bundle

    def import_bundle(self, bundle: dict) -> dict:
        """Import intelligence bundle into program."""
        imported = {"assets": 0, "relationships": 0, "evidence": 0, "reasoning": 0, "notes": 0}
        
        # Import graph
        if "graph" in bundle:
            for node in bundle["graph"].get("nodes", []):
                self.graph.add_asset(
                    asset_type=node.get("type", ""),
                    value=node.get("value", ""),
                    label=node.get("label", ""),
                    criticality=node.get("criticality", 0),
                    source_module="import",
                    confidence=node.get("confidence", 50),
                )
                imported["assets"] += 1
                
            for edge in bundle["graph"].get("edges", []):
                # Find assets by value
                with self.db.session_factory() as session:
                    src = session.query(IntelAsset).filter(
                        IntelAsset.program_id == self.program_id,
                        IntelAsset.normalized_value == normalize_asset(edge["source"])
                    ).first()
                    dst = session.query(IntelAsset).filter(
                        IntelAsset.program_id == self.program_id,
                        IntelAsset.normalized_value == normalize_asset(edge["target"])
                    ).first()
                    if src and dst:
                        self.graph.add_relationship(
                            src_asset_id=src.id,
                            dst_asset_id=dst.id,
                            relationship_type=edge.get("relation", "related"),
                            confidence=edge.get("confidence", 50),
                            source_module="import",
                        )
                        imported["relationships"] += 1
                        
        return imported