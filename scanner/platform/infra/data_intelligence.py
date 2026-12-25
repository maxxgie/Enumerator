"""Data Intelligence, Normalization, and Correlation Layer.

This module transforms raw engine output into unified, actionable security
intelligence. It provides:

- Common entity models (Asset, Technology, Service, Endpoint, Finding)
- Data normalization and entity resolution
- Deduplication system
- Relationship graph
- Evidence tracking
- Confidence scoring
- Historical tracking
- Correlation engine
- Intelligence search

The layer is engine-agnostic: it processes normalized results, not raw output.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
import re
import queue
import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.data_intelligence")

# ---------------------------------------------------------------------------
# Entity types
# ---------------------------------------------------------------------------

class EntityType(str, Enum):
    ASSET = "asset"
    TECHNOLOGY = "technology"
    SERVICE = "service"
    ENDPOINT = "endpoint"
    FINDING = "finding"
    IP = "ip"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    CERTIFICATE = "certificate"
    ASN = "asn"
    CLOUD = "cloud"


class ConfidenceLevel(str, Enum):
    CONFIRMED = "confirmed"       # 95-100%
    HIGH = "high"                 # 70-94%
    POSSIBLE = "possible"         # 40-69%
    WEAK = "weak"                 # <40%


def confidence_level(score: float) -> ConfidenceLevel:
    if score >= 0.95:
        return ConfidenceLevel.CONFIRMED
    if score >= 0.70:
        return ConfidenceLevel.HIGH
    if score >= 0.40:
        return ConfidenceLevel.POSSIBLE
    return ConfidenceLevel.WEAK


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass
class Evidence:
    """Evidence supporting an intelligence record."""

    evidence_id: str = field(default_factory=lambda: f"ev-{uuid.uuid4().hex[:12]}")
    source_engine: str = ""
    execution_id: str = ""
    description: str = ""
    raw_data: str = ""
    timestamp: float = field(default_factory=time.monotonic)
    confidence: float = 0.5
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "source_engine": self.source_engine,
            "execution_id": self.execution_id,
            "description": self.description,
            "raw_data": self.raw_data[:500],
            "timestamp": self.timestamp,
            "confidence": self.confidence,
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Common entity models
# ---------------------------------------------------------------------------

@dataclass
class Asset:
    """Unified asset entity (domain, subdomain, IP, URL, application)."""

    asset_id: str = field(default_factory=lambda: f"asset-{uuid.uuid4().hex[:12]}")
    value: str = ""
    asset_type: str = EntityType.ASSET.value
    normalized_value: str = ""
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.normalized_value:
            self.normalized_value = self._normalize(self.value)

    @staticmethod
    def _normalize(value: str) -> str:
        """Normalize a value for deduplication."""
        v = value.strip().lower()
        # remove trailing slashes
        v = v.rstrip("/")
        # remove protocol
        v = re.sub(r"^https?://", "", v)
        # remove www prefix
        v = re.sub(r"^www\.", "", v)
        return v

    @property
    def confidence_level(self) -> ConfidenceLevel:
        return confidence_level(self.confidence)

    def to_dict(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "value": self.value,
            "asset_type": self.asset_type,
            "normalized_value": self.normalized_value,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "confidence": self.confidence,
            "confidence_level": self.confidence_level.value,
            "sources": list(self.sources),
            "evidence_count": len(self.evidence),
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
        }


@dataclass
class Technology:
    """Unified technology entity."""

    tech_id: str = field(default_factory=lambda: f"tech-{uuid.uuid4().hex[:12]}")
    name: str = ""
    version: str = ""
    category: str = ""
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    affected_assets: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def confidence_level(self) -> ConfidenceLevel:
        return confidence_level(self.confidence)

    def to_dict(self) -> dict:
        return {
            "tech_id": self.tech_id,
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "confidence": self.confidence,
            "confidence_level": self.confidence_level.value,
            "sources": list(self.sources),
            "evidence_count": len(self.evidence),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "affected_assets": list(self.affected_assets),
            "metadata": dict(self.metadata),
        }


@dataclass
class Service:
    """Unified service entity (port + protocol + service + version)."""

    service_id: str = field(default_factory=lambda: f"svc-{uuid.uuid4().hex[:12]}")
    host: str = ""
    port: int = 0
    protocol: str = "tcp"
    service_name: str = ""
    version: str = ""
    banner: str = ""
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def confidence_level(self) -> ConfidenceLevel:
        return confidence_level(self.confidence)

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}/{self.protocol}"

    def to_dict(self) -> dict:
        return {
            "service_id": self.service_id,
            "host": self.host,
            "port": self.port,
            "protocol": self.protocol,
            "service_name": self.service_name,
            "version": self.version,
            "banner": self.banner,
            "confidence": self.confidence,
            "confidence_level": confidence_level(self.confidence).value,
            "sources": list(self.sources),
            "evidence_count": len(self.evidence),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "metadata": dict(self.metadata),
        }


@dataclass
class Endpoint:
    """Unified endpoint entity (URL + path + params + methods)."""

    endpoint_id: str = field(default_factory=lambda: f"ep-{uuid.uuid4().hex[:12]}")
    url: str = ""
    path: str = ""
    methods: List[str] = field(default_factory=list)
    parameters: List[str] = field(default_factory=list)
    status_code: int = 0
    content_type: str = ""
    title: str = ""
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def confidence_level(self) -> ConfidenceLevel:
        return confidence_level(self.confidence)

    def to_dict(self) -> dict:
        return {
            "endpoint_id": self.endpoint_id,
            "url": self.url,
            "path": self.path,
            "methods": list(self.methods),
            "parameters": list(self.parameters),
            "status_code": self.status_code,
            "content_type": self.content_type,
            "title": self.title,
            "confidence": self.confidence,
            "confidence_level": confidence_level(self.confidence).value,
            "sources": list(self.sources),
            "evidence_count": len(self.evidence),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "metadata": dict(self.metadata),
        }


@dataclass
class Finding:
    """Unified finding entity (vulnerability, misconfiguration, exposure)."""

    finding_id: str = field(default_factory=lambda: f"finding-{uuid.uuid4().hex[:12]}")
    name: str = ""
    severity: Severity = Severity.INFO
    template_id: str = ""
    affected_asset: str = ""
    description: str = ""
    confidence: float = 0.5
    sources: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    status: str = "open"
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def confidence_level(self) -> ConfidenceLevel:
        return confidence_level(self.confidence)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "name": self.name,
            "severity": self.severity.value,
            "template_id": self.template_id,
            "affected_asset": self.affected_asset,
            "description": self.description,
            "confidence": self.confidence,
            "confidence_level": confidence_level(self.confidence).value,
            "sources": list(self.sources),
            "evidence_count": len(self.evidence),
            "status": self.status,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Relationship graph
# ---------------------------------------------------------------------------

@dataclass
class Relationship:
    """A relationship between two entities."""

    rel_id: str = field(default_factory=lambda: f"rel-{uuid.uuid4().hex[:12]}")
    source_id: str = ""
    source_type: str = ""
    target_id: str = ""
    target_type: str = ""
    rel_type: str = ""  # "has_service", "runs_technology", "has_finding", etc.
    confidence: float = 1.0
    created_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "rel_id": self.rel_id,
            "source_id": self.source_id,
            "source_type": self.source_type,
            "target_id": self.target_id,
            "target_type": self.target_type,
            "rel_type": self.rel_type,
            "confidence": self.confidence,
            "created_at": self.created_at,
            "metadata": dict(self.metadata),
        }


class RelationshipGraph:
    """Manages relationships between intelligence entities."""

    def __init__(self):
        self._relationships: List[Relationship] = []
        self._adjacency: Dict[str, List[Relationship]] = defaultdict(list)
        self._lock = threading.Lock()

    def add(self, rel: Relationship) -> None:
        with self._lock:
            self._relationships.append(rel)
            self._adjacency[rel.source_id].append(rel)
            self._adjacency[rel.target_id].append(rel)

    def get_related(self, entity_id: str, rel_type: Optional[str] = None) -> List[Relationship]:
        with self._lock:
            rels = self._adjacency.get(entity_id, [])
            if rel_type:
                return [r for r in rels if r.rel_type == rel_type]
            return list(rels)

    def get_neighbors(self, entity_id: str) -> List[str]:
        """Get IDs of entities related to this one."""
        with self._lock:
            neighbors = set()
            for r in self._adjacency.get(entity_id, []):
                if r.source_id == entity_id:
                    neighbors.add(r.target_id)
                else:
                    neighbors.add(r.source_id)
            return list(neighbors)

    def find_path(self, start_id: str, end_id: str) -> List[str]:
        """Find a path between two entities (BFS)."""
        with self._lock:
            if start_id == end_id:
                return [start_id]
            visited = {start_id}
            queue = deque([(start_id, [start_id])])
            while queue:
                current, path = queue.popleft()
                for r in self._adjacency.get(current, []):
                    neighbor = r.target_id if r.source_id == current else r.source_id
                    if neighbor == end_id:
                        return path + [neighbor]
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append((neighbor, path + [neighbor]))
            return []

    def get_all(self) -> List[Relationship]:
        with self._lock:
            return list(self._relationships)

    def count(self) -> int:
        with self._lock:
            return len(self._relationships)


# ---------------------------------------------------------------------------
# Entity store (unified intelligence database)
# ---------------------------------------------------------------------------

class EntityStore:
    """In-memory store for unified intelligence entities.

    Provides deduplication, entity resolution, and querying.
    """

    def __init__(self):
        self._assets: Dict[str, Asset] = {}          # normalized_value -> Asset
        self._technologies: Dict[str, Technology] = {}  # name+version -> Technology
        self._services: Dict[str, Service] = {}        # host:port/proto -> Service
        self._endpoints: Dict[str, Endpoint] = {}      # normalized url -> Endpoint
        self._findings: Dict[str, Finding] = {}        # template_id+asset -> Finding
        self._lock = threading.RLock()
        self._relationships = RelationshipGraph()

        # indexes
        self._asset_by_source: Dict[str, List[str]] = defaultdict(list)
        self._tech_by_asset: Dict[str, List[str]] = defaultdict(list)

    # -- assets ---------------------------------------------------------------

    def add_asset(self, value: str, asset_type: str = "asset", source: str = "",
                  confidence: float = 0.5, evidence: Optional[Evidence] = None) -> Asset:
        """Add or update an asset. Deduplicates by normalized value."""
        normalized = Asset._normalize(value)
        with self._lock:
            existing = self._assets.get(normalized)
            if existing is not None:
                # update existing
                existing.last_seen = time.monotonic()
                if source and source not in existing.sources:
                    existing.sources.append(source)
                if evidence is not None:
                    existing.evidence.append(evidence)
                # increase confidence when multiple sources
                if len(existing.sources) > 1:
                    existing.confidence = min(1.0, existing.confidence + 0.1)
                if confidence > existing.confidence:
                    existing.confidence = confidence
                return existing

            # create new
            asset = Asset(
                value=value,
                asset_type=asset_type,
                normalized_value=normalized,
                confidence=confidence,
                sources=[source] if source else [],
                evidence=[evidence] if evidence else [],
            )
            self._assets[normalized] = asset
            if source:
                self._asset_by_source[source].append(normalized)
            return asset

    def get_asset(self, value: str) -> Optional[Asset]:
        normalized = Asset._normalize(value)
        with self._lock:
            return self._assets.get(normalized)

    def list_assets(self, asset_type: Optional[str] = None) -> List[Asset]:
        with self._lock:
            assets = list(self._assets.values())
            if asset_type:
                assets = [a for a in assets if a.asset_type == asset_type]
            return assets

    def asset_count(self) -> int:
        with self._lock:
            return len(self._assets)

    # -- technologies ---------------------------------------------------------

    def add_technology(self, name: str, version: str = "", category: str = "",
                       source: str = "", confidence: float = 0.5,
                       evidence: Optional[Evidence] = None,
                       affected_asset: str = "") -> Technology:
        """Add or update a technology. Deduplicates by name+version."""
        key = f"{name.lower()}:{version.lower()}"
        with self._lock:
            existing = self._technologies.get(key)
            if existing is not None:
                existing.last_seen = time.monotonic()
                if source and source not in existing.sources:
                    existing.sources.append(source)
                if evidence is not None:
                    existing.evidence.append(evidence)
                if affected_asset and affected_asset not in existing.affected_assets:
                    existing.affected_assets.append(affected_asset)
                if len(existing.sources) > 1:
                    existing.confidence = min(1.0, existing.confidence + 0.1)
                if confidence > existing.confidence:
                    existing.confidence = confidence
                return existing

            tech = Technology(
                name=name,
                version=version,
                category=category,
                confidence=confidence,
                sources=[source] if source else [],
                evidence=[evidence] if evidence else [],
                affected_assets=[affected_asset] if affected_asset else [],
            )
            self._technologies[key] = tech
            if affected_asset:
                self._tech_by_asset[affected_asset].append(key)
            return tech

    def get_technology(self, name: str, version: str = "") -> Optional[Technology]:
        key = f"{name.lower()}:{version.lower()}"
        with self._lock:
            return self._technologies.get(key)

    def list_technologies(self) -> List[Technology]:
        with self._lock:
            return list(self._technologies.values())

    def tech_count(self) -> int:
        with self._lock:
            return len(self._technologies)

    # -- services ------------------------------------------------------------

    def add_service(self, host: str, port: int, protocol: str = "tcp",
                    service_name: str = "", version: str = "", banner: str = "",
                    source: str = "", confidence: float = 0.5,
                    evidence: Optional[Evidence] = None) -> Service:
        """Add or update a service. Deduplicates by host:port/protocol."""
        svc = Service(
            host=host, port=port, protocol=protocol,
            service_name=service_name, version=version, banner=banner,
            confidence=confidence, sources=[source] if source else [],
            evidence=[evidence] if evidence else [],
        )
        key = svc.key
        with self._lock:
            existing = self._services.get(key)
            if existing is not None:
                existing.last_seen = time.monotonic()
                if source and source not in existing.sources:
                    existing.sources.append(source)
                if evidence is not None:
                    existing.evidence.append(evidence)
                if service_name and not existing.service_name:
                    existing.service_name = service_name
                if version and not existing.version:
                    existing.version = version
                if banner and not existing.banner:
                    existing.banner = banner
                if len(existing.sources) > 1:
                    existing.confidence = min(1.0, existing.confidence + 0.1)
                if confidence > existing.confidence:
                    existing.confidence = confidence
                return existing

            self._services[key] = svc
            return svc

    def get_service(self, host: str, port: int, protocol: str = "tcp") -> Optional[Service]:
        key = f"{host}:{port}/{protocol}"
        with self._lock:
            return self._services.get(key)

    def list_services(self) -> List[Service]:
        with self._lock:
            return list(self._services.values())

    def service_count(self) -> int:
        with self._lock:
            return len(self._services)

    # -- endpoints -----------------------------------------------------------

    def add_endpoint(self, url: str, path: str = "", methods: Optional[List[str]] = None,
                     parameters: Optional[List[str]] = None, status_code: int = 0,
                     content_type: str = "", title: str = "",
                     source: str = "", confidence: float = 0.5,
                     evidence: Optional[Evidence] = None) -> Endpoint:
        """Add or update an endpoint. Deduplicates by normalized URL."""
        normalized = Asset._normalize(url)
        with self._lock:
            existing = self._endpoints.get(normalized)
            if existing is not None:
                existing.last_seen = time.monotonic()
                if source and source not in existing.sources:
                    existing.sources.append(source)
                if evidence is not None:
                    existing.evidence.append(evidence)
                if methods:
                    for m in methods:
                        if m not in existing.methods:
                            existing.methods.append(m)
                if parameters:
                    for p in parameters:
                        if p not in existing.parameters:
                            existing.parameters.append(p)
                if status_code and not existing.status_code:
                    existing.status_code = status_code
                if content_type and not existing.content_type:
                    existing.content_type = content_type
                if title and not existing.title:
                    existing.title = title
                if len(existing.sources) > 1:
                    existing.confidence = min(1.0, existing.confidence + 0.1)
                if confidence > existing.confidence:
                    existing.confidence = confidence
                return existing

            ep = Endpoint(
                url=url,
                path=path or url,
                methods=methods or [],
                parameters=parameters or [],
                status_code=status_code,
                content_type=content_type,
                title=title,
                confidence=confidence,
                sources=[source] if source else [],
                evidence=[evidence] if evidence else [],
            )
            self._endpoints[normalized] = ep
            return ep

    def list_endpoints(self) -> List[Endpoint]:
        with self._lock:
            return list(self._endpoints.values())

    def endpoint_count(self) -> int:
        with self._lock:
            return len(self._endpoints)

    # -- findings ------------------------------------------------------------

    def add_finding(self, name: str, severity: str = "info", template_id: str = "",
                    affected_asset: str = "", description: str = "",
                    source: str = "", confidence: float = 0.5,
                    evidence: Optional[Evidence] = None) -> Finding:
        """Add or update a finding. Deduplicates by template_id+affected_asset."""
        key = f"{template_id or name}:{Asset._normalize(affected_asset)}"
        with self._lock:
            existing = self._findings.get(key)
            if existing is not None:
                existing.last_seen = time.monotonic()
                if source and source not in existing.sources:
                    existing.sources.append(source)
                if evidence is not None:
                    existing.evidence.append(evidence)
                if len(existing.sources) > 1:
                    existing.confidence = min(1.0, existing.confidence + 0.1)
                if confidence > existing.confidence:
                    existing.confidence = confidence
                return existing

            try:
                sev = Severity(severity.lower())
            except ValueError:
                sev = Severity.INFO

            finding = Finding(
                name=name,
                severity=sev,
                template_id=template_id,
                affected_asset=affected_asset,
                description=description,
                confidence=confidence,
                sources=[source] if source else [],
                evidence=[evidence] if evidence else [],
            )
            self._findings[key] = finding
            return finding

    def list_findings(self, severity: Optional[str] = None) -> List[Finding]:
        with self._lock:
            findings = list(self._findings.values())
            if severity:
                findings = [f for f in findings if f.severity.value == severity.lower()]
            return findings

    def finding_count(self) -> int:
        with self._lock:
            return len(self._findings)

    # -- relationships -------------------------------------------------------

    @property
    def relationships(self) -> RelationshipGraph:
        return self._relationships

    def link(self, source_id: str, source_type: str, target_id: str,
             target_type: str, rel_type: str, confidence: float = 1.0) -> Relationship:
        """Create a relationship between two entities."""
        rel = Relationship(
            source_id=source_id,
            source_type=source_type,
            target_id=target_id,
            target_type=target_type,
            rel_type=rel_type,
            confidence=confidence,
        )
        self._relationships.add(rel)
        return rel

    # -- search --------------------------------------------------------------

    def search(self, query: str) -> Dict[str, List[Any]]:
        """Search across all entities."""
        q = query.lower()
        results: Dict[str, List[Any]] = {
            "assets": [],
            "technologies": [],
            "services": [],
            "endpoints": [],
            "findings": [],
        }
        with self._lock:
            for a in self._assets.values():
                if q in a.value.lower() or q in a.normalized_value:
                    results["assets"].append(a.to_dict())
            for t in self._technologies.values():
                if q in t.name.lower() or q in t.version.lower() or q in t.category.lower():
                    results["technologies"].append(t.to_dict())
            for s in self._services.values():
                if q in s.host.lower() or q in s.service_name.lower() or q in s.banner.lower() or q in s.version.lower():
                    results["services"].append(s.to_dict())
            for e in self._endpoints.values():
                if q in e.url.lower() or q in e.path.lower() or q in e.title.lower():
                    results["endpoints"].append(e.to_dict())
            for f in self._findings.values():
                if q in f.name.lower() or q in f.description.lower() or q in f.affected_asset.lower():
                    results["findings"].append(f.to_dict())
        return results

    # -- statistics ----------------------------------------------------------

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "assets": len(self._assets),
                "technologies": len(self._technologies),
                "services": len(self._services),
                "endpoints": len(self._endpoints),
                "findings": len(self._findings),
                "relationships": self._relationships.count(),
            }

    def clear(self) -> None:
        with self._lock:
            self._assets.clear()
            self._technologies.clear()
            self._services.clear()
            self._endpoints.clear()
            self._findings.clear()
            self._asset_by_source.clear()
            self._tech_by_asset.clear()


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class Normalizer:
    """Converts normalized engine results into unified intelligence entities."""

    def __init__(self, store: EntityStore):
        self.store = store

    def normalize_result(self, result: Any) -> None:
        """Normalize a single NormalizedResult into the entity store."""
        data_type = getattr(result, "data_type", "raw")
        value = getattr(result, "value", None)
        source = getattr(result, "engine_id", "")
        metadata = getattr(result, "metadata", {})
        raw = getattr(result, "raw", "")

        evidence = Evidence(
            source_engine=source,
            description=f"Detected by {source}",
            raw_data=raw or str(value),
            metadata=metadata,
        )

        if data_type in ("domain", "subdomain", "asset", "host", "ip"):
            self.store.add_asset(
                value=str(value),
                asset_type=data_type,
                source=source,
                confidence=0.7,
                evidence=evidence,
            )
        elif data_type in ("technology", "tech"):
            name = metadata.get("name", str(value))
            version = metadata.get("version", "")
            category = metadata.get("category", "")
            self.store.add_technology(
                name=name,
                version=version,
                category=category,
                source=source,
                confidence=0.7,
                evidence=evidence,
            )
        elif data_type in ("port", "service"):
            host = metadata.get("host", "")
            port = metadata.get("port", 0)
            if isinstance(value, int):
                port = value
            protocol = metadata.get("protocol", "tcp")
            service_name = metadata.get("service", "")
            version = metadata.get("version", "")
            self.store.add_service(
                host=host,
                port=int(port) if port else 0,
                protocol=protocol,
                service_name=service_name,
                version=version,
                source=source,
                confidence=0.7,
                evidence=evidence,
            )
        elif data_type in ("url", "endpoint"):
            url = str(value)
            path = metadata.get("path", "")
            methods = metadata.get("methods", [])
            status_code = metadata.get("status_code", 0)
            content_type = metadata.get("content_type", "")
            title = metadata.get("title", "")
            self.store.add_endpoint(
                url=url,
                path=path,
                methods=methods,
                status_code=status_code,
                content_type=content_type,
                title=title,
                source=source,
                confidence=0.7,
                evidence=evidence,
            )
        elif data_type in ("vulnerability", "finding"):
            name = metadata.get("name", str(value))
            severity = metadata.get("severity", "info")
            template_id = metadata.get("template_id", "")
            affected_asset = metadata.get("affected_asset", str(value))
            description = metadata.get("description", "")
            self.store.add_finding(
                name=name,
                severity=severity,
                template_id=template_id,
                affected_asset=affected_asset,
                description=description,
                source=source,
                confidence=0.7,
                evidence=evidence,
            )
        else:
            # store as asset by default
            self.store.add_asset(
                value=str(value),
                asset_type=data_type,
                source=source,
                confidence=0.5,
                evidence=evidence,
            )

    def normalize_batch(self, results: List[Any]) -> None:
        """Normalize a batch of results."""
        for r in results:
            try:
                self.normalize_result(r)
            except Exception as exc:  # noqa: BLE001
                logger.error("normalization failed for result: %s", exc)


# ---------------------------------------------------------------------------
# Correlation engine
# ---------------------------------------------------------------------------

class CorrelationEngine:
    """Creates higher-level intelligence from correlated entities."""

    def __init__(self, store: EntityStore):
        self.store = store
        self._correlations: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    def run_correlations(self) -> List[Dict[str, Any]]:
        """Run all correlation rules and return new findings."""
        new_correlations = []
        new_correlations.extend(self._correlate_tech_versions())
        new_correlations.extend(self._correlate_open_ports())
        new_correlations.extend(self._correlate_tech_endpoints())
        with self._lock:
            self._correlations.extend(new_correlations)
        return new_correlations

    def _correlate_tech_versions(self) -> List[Dict[str, Any]]:
        """Correlate technology + version to known vulnerabilities."""
        correlations = []
        # Known vulnerable versions (simplified)
        vulnerable_versions = {
            ("apache", "2.4.49"): "CVE-2021-41773 path traversal",
            ("apache", "2.4.50"): "CVE-2021-42013 path traversal",
            ("log4j", "2.14.1"): "CVE-2021-44228 RCE",
            ("spring", "2.6.0"): "CVE-2022-22965 RCE",
        }
        for tech in self.store.list_technologies():
            key = (tech.name.lower(), tech.version.lower())
            if key in vulnerable_versions:
                desc = vulnerable_versions[key]
                finding = self.store.add_finding(
                    name=f"Potentially vulnerable {tech.name} {tech.version}",
                    severity="high",
                    template_id=f"version-correlation-{tech.name}-{tech.version}",
                    affected_asset=",".join(tech.affected_assets),
                    description=desc,
                    source="correlation-engine",
                    confidence=0.8,
                )
                correlations.append({
                    "type": "tech_version_vulnerability",
                    "technology": tech.name,
                    "version": tech.version,
                    "finding": finding.to_dict(),
                })
        return correlations

    def _correlate_open_ports(self) -> List[Dict[str, Any]]:
        """Correlate open ports to potential exposures."""
        correlations = []
        risky_ports = {
            3306: "MySQL database exposed",
            5432: "PostgreSQL database exposed",
            27017: "MongoDB database exposed",
            6379: "Redis cache exposed",
            9200: "Elasticsearch exposed",
            11211: "Memcached exposed",
        }
        for svc in self.store.list_services():
            if svc.port in risky_ports:
                desc = risky_ports[svc.port]
                finding = self.store.add_finding(
                    name=f"Exposed {svc.service_name or 'service'} on port {svc.port}",
                    severity="medium",
                    template_id=f"port-exposure-{svc.port}",
                    affected_asset=svc.host,
                    description=desc,
                    source="correlation-engine",
                    confidence=0.9,
                )
                correlations.append({
                    "type": "port_exposure",
                    "host": svc.host,
                    "port": svc.port,
                    "finding": finding.to_dict(),
                })
        return correlations

    def _correlate_tech_endpoints(self) -> List[Dict[str, Any]]:
        """Correlate technologies with endpoints for attack surface."""
        correlations = []
        # WordPress + wp-admin endpoint
        wp_techs = [t for t in self.store.list_technologies() if "wordpress" in t.name.lower()]
        admin_eps = [e for e in self.store.list_endpoints() if "wp-admin" in e.url.lower() or "wp-login" in e.url.lower()]
        if wp_techs and admin_eps:
            for tech in wp_techs:
                for ep in admin_eps:
                    correlations.append({
                        "type": "tech_endpoint_attack_surface",
                        "technology": tech.name,
                        "endpoint": ep.url,
                        "description": "WordPress admin endpoint detected",
                    })
        return correlations

    def get_correlations(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._correlations)


# ---------------------------------------------------------------------------
# Historical tracking
# ---------------------------------------------------------------------------

@dataclass
class HistoryEntry:
    """A historical change record."""

    entry_id: str = field(default_factory=lambda: f"hist-{uuid.uuid4().hex[:12]}")
    entity_type: str = ""
    entity_id: str = ""
    change_type: str = ""  # "created", "updated", "removed"
    old_value: Any = None
    new_value: Any = None
    timestamp: float = field(default_factory=time.monotonic)
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "entry_id": self.entry_id,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "change_type": self.change_type,
            "old_value": self.old_value,
            "new_value": self.new_value,
            "timestamp": self.timestamp,
            "source": self.source,
        }


class HistoryTracker:
    """Tracks historical changes to intelligence entities."""

    def __init__(self, max_entries: int = 10000):
        self.max_entries = max_entries
        self._entries: List[HistoryEntry] = []
        self._lock = threading.Lock()

    def record(self, entity_type: str, entity_id: str, change_type: str,
               old_value: Any = None, new_value: Any = None, source: str = "") -> HistoryEntry:
        entry = HistoryEntry(
            entity_type=entity_type,
            entity_id=entity_id,
            change_type=change_type,
            old_value=old_value,
            new_value=new_value,
            source=source,
        )
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                self._entries = self._entries[-self.max_entries:]
        return entry

    def get_history(self, entity_type: Optional[str] = None,
                    entity_id: Optional[str] = None,
                    limit: int = 100) -> List[HistoryEntry]:
        with self._lock:
            entries = list(self._entries)
        if entity_type:
            entries = [e for e in entries if e.entity_type == entity_type]
        if entity_id:
            entries = [e for e in entries if e.entity_id == entity_id]
        return entries[-limit:]

    def count(self) -> int:
        with self._lock:
            return len(self._entries)


# ---------------------------------------------------------------------------
# Data Intelligence Manager (orchestrator)
# ---------------------------------------------------------------------------

class DataIntelligenceManager:
    """Orchestrates the full intelligence processing pipeline.

    Supports both synchronous ingestion and asynchronous processing
    via an internal message queue and background workers.
    """

    def __init__(self, async_workers: int = 2, queue_size: int = 10000):
        self.store = EntityStore()
        self.normalizer = Normalizer(self.store)
        self.correlator = CorrelationEngine(self.store)
        self.history = HistoryTracker()
        self._lock = threading.Lock()

        # async processing
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._async_workers = async_workers
        self._worker_threads: List[threading.Thread] = []
        self._running = False
        self._correlation_interval = 2.0  # seconds between correlation runs
        self._correlation_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def ingest(self, results: List[Any]) -> None:
        """Ingest a batch of normalized results into the intelligence store."""
        # record history before
        for r in results:
            data_type = getattr(r, "data_type", "unknown")
            value = getattr(r, "value", None)
            self.history.record(
                entity_type=data_type,
                entity_id=str(value),
                change_type="ingested",
                new_value=value,
                source=getattr(r, "engine_id", ""),
            )
        self.normalizer.normalize_batch(results)

    def enqueue(self, results: List[Any]) -> None:
        """Enqueue results for asynchronous processing."""
        for r in results:
            try:
                self._queue.put_nowait(r)
            except queue.Full:
                logger.warning("intelligence queue full, dropping result")

    def start_async(self) -> None:
        """Start background workers for async processing."""
        if self._running:
            return
        self._running = True
        for i in range(self._async_workers):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"intel-worker-{i}",
                daemon=True,
            )
            t.start()
            self._worker_threads.append(t)
        # start correlation thread
        self._correlation_thread = threading.Thread(
            target=self._correlation_loop,
            name="intel-correlator",
            daemon=True,
        )
        self._correlation_thread.start()
        logger.info("data intelligence async processing started (%d workers)", self._async_workers)

    def stop_async(self) -> None:
        """Stop background workers."""
        self._running = False
        self._stop_event.set()
        for t in self._worker_threads:
            t.join(timeout=2.0)
        if self._correlation_thread:
            self._correlation_thread.join(timeout=2.0)
        self._worker_threads.clear()
        self._correlation_thread = None
        self._stop_event.clear()
        logger.info("data intelligence async processing stopped")

    def _worker_loop(self) -> None:
        """Background worker loop that processes queued results."""
        while self._running and not self._stop_event.is_set():
            try:
                item = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self.normalizer.normalize_result(item)
                # record history
                data_type = getattr(item, "data_type", "unknown")
                value = getattr(item, "value", None)
                self.history.record(
                    entity_type=data_type,
                    entity_id=str(value),
                    change_type="ingested",
                    new_value=value,
                    source=getattr(item, "engine_id", ""),
                )
            except Exception as exc:  # noqa: BLE001
                logger.error("async normalization failed: %s", exc)
            finally:
                self._queue.task_done()

    def _correlation_loop(self) -> None:
        """Background correlation loop."""
        while self._running and not self._stop_event.is_set():
            time.sleep(self._correlation_interval)
            if not self._running:
                break
            try:
                self.correlator.run_correlations()
            except Exception as exc:  # noqa: BLE001
                logger.error("async correlation failed: %s", exc)

    def correlate(self) -> List[Dict[str, Any]]:
        """Run correlation rules."""
        return self.correlator.run_correlations()

    def search(self, query: str) -> Dict[str, List[Any]]:
        """Search across all intelligence."""
        return self.store.search(query)

    def attach_to_bus(self, bus: Any) -> None:
        """Attach this manager to an event bus for real-time ingestion."""
        if bus is None or bus is getattr(self, "_event_bus", None):
            return
        self._event_bus = bus
        # Subscribe to task completion events to ingest results. Support both
        # the platform bus (subscribe(kind, handler)) and the infra bus
        # (subscribe(kind, handler, component=...)).
        for kind, handler in (
            ("task.completed", self._on_task_completed),
            ("result.created", self._on_result_created),
            ("recon.progress", self._on_recon_progress),
        ):
            try:
                bus.subscribe(kind, handler)
            except TypeError:
                try:
                    bus.subscribe(kind, handler, component="data-intelligence")
                except Exception:  # noqa: BLE001
                    pass
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    def _event_payload(event: Any) -> Any:
        payload = getattr(event, "data", None)
        if payload is None:
            payload = getattr(event, "payload", None)
        return payload

    def _on_task_completed(self, event: Any) -> None:
        """Handle task completion events by ingesting results."""
        try:
            payload = self._event_payload(event)
            if payload is not None:
                if isinstance(payload, list):
                    self.ingest(payload)
                else:
                    self.ingest([payload])
        except Exception:  # noqa: BLE001
            pass

    def _on_result_created(self, event: Any) -> None:
        """Handle result creation events by ingesting data."""
        try:
            payload = self._event_payload(event)
            if payload is not None:
                if isinstance(payload, list):
                    self.ingest(payload)
                else:
                    self.ingest([payload])
        except Exception:  # noqa: BLE001
            pass

    def _on_recon_progress(self, event: Any) -> None:
        """Handle recon progress events to ingest discovered assets."""
        try:
            payload = self._event_payload(event)
            if payload and isinstance(payload, dict):
                stage = payload.get("stage", "")
                # Ingest recon results at key stages
                if stage in ("completed", "discovered", "finished"):
                    data = payload.get("data", {})
                    if isinstance(data, list):
                        self.ingest(data)
                    elif isinstance(data, dict):
                        self.ingest([data])
        except Exception:  # noqa: BLE001
            pass

    @staticmethod
    def _event_payload(event: Any) -> Any:
        payload = getattr(event, "data", None)
        if payload is None:
            payload = getattr(event, "payload", None)
        return payload

    def get_stats(self) -> Dict[str, Any]:
        stats = self.store.stats()
        stats["history_entries"] = self.history.count()
        stats["correlations"] = len(self.correlator.get_correlations())
        return stats

    def get_all_entities(self) -> Dict[str, Any]:
        return {
            "assets": [a.to_dict() for a in self.store.list_assets()],
            "technologies": [t.to_dict() for t in self.store.list_technologies()],
            "services": [s.to_dict() for s in self.store.list_services()],
            "endpoints": [e.to_dict() for e in self.store.list_endpoints()],
            "findings": [f.to_dict() for f in self.store.list_findings()],
            "relationships": [r.to_dict() for r in self.store.relationships.get_all()],
        }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_data_intelligence_manager() -> DataIntelligenceManager:
    return DataIntelligenceManager()


__all__ = [
    "EntityType",
    "ConfidenceLevel",
    "Severity",
    "Evidence",
    "Asset",
    "Technology",
    "Service",
    "Endpoint",
    "Finding",
    "Relationship",
    "RelationshipGraph",
    "EntityStore",
    "Normalizer",
    "CorrelationEngine",
    "HistoryTracker",
    "HistoryEntry",
    "DataIntelligenceManager",
    "create_data_intelligence_manager",
    "confidence_level",
]
