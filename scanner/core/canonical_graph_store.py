"""Canonical asset/evidence graph persistence (schema v41).

One merged node per real-world entity per program, projected from every
legacy store (domains/subdomains, targets, intel assets, network assets,
web/crawl URLs, endpoints, findings, security findings, and the three
evidence stores). Every legacy row that contributes to a node leaves a
GraphNodeSource provenance row, so merges are auditable and sync is
idempotent. Legacy tables are never modified by this store.
"""

from __future__ import annotations

from typing import Any, cast

import hashlib
import json
import re
from collections import Counter, deque
from urllib.parse import urlunsplit

try:  # scope helpers live next to this module; keep import local-safe
    from urllib.parse import urlparse

    from .scope import host_of
except Exception:  # pragma: no cover - fallback if package layout changes
    from urllib.parse import urlparse

    def host_of(value):  # type: ignore
        v = (value or "").strip().lower()
        return v.split("/")[0].split(":")[0].rstrip(".")


SEVERITY_RANK = {
    "informational": 0, "info": 0, "none": 0, "unknown": 0,
    "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4, "crit": 4,
}
_RANK_SEVERITY = {0: "informational", 1: "low", 2: "medium", 3: "high", 4: "critical"}

KIND_MAP = {
    "domain": "host", "subdomain": "host", "host": "host", "hostname": "host",
    "ip": "ip", "ip_address": "ip", "address": "ip",
    "url": "url", "page": "url", "route": "url", "api_endpoint": "url",
    "endpoint": "url", "path": "url",
    "service": "service", "technology": "technology", "tech": "technology",
    "finding": "finding", "evidence": "evidence",
    "application": "application", "certificate": "certificate",
    "header": "header", "cookie": "cookie", "parameter": "parameter",
    "form": "form", "js_file": "js_file", "auth_mechanism": "auth_mechanism",
    "user_role": "user_role",
}

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")


def _loads(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _dumps(value) -> str:
    return json.dumps(value if value is not None else {}, default=str)


def normalize_severity(value) -> str:
    v = str(value or "").strip().lower()
    if v in ("", "info", "none", "unknown"):
        return "informational"
    if v == "crit":
        return "critical"
    if v == "moderate":
        return "medium"
    return v if v in _RANK_SEVERITY.values() else "informational"


def severity_rank(value) -> int:
    return SEVERITY_RANK.get(str(value or "").strip().lower(), 0)


def parse_confidence(value, default: int = 50) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return 100 if value else 0
    if isinstance(value, (int, float)):
        v = float(value)
        if 0.0 <= v <= 1.0 and isinstance(value, float):
            return max(0, min(100, round(v * 100)))
        return max(0, min(100, int(v)))
    s = str(value).strip().lower()
    words = {"high": 85, "medium": 60, "moderate": 60, "low": 30,
             "confirmed": 90, "critical": 95, "informational": 10, "info": 10}
    if s in words:
        return words[s]
    try:
        v = float(s)
    except ValueError:
        return default
    if 0.0 <= v <= 1.0:
        return max(0, min(100, round(v * 100)))
    return max(0, min(100, int(v)))


def normalize_url(value: str) -> str:
    v = (value or "").strip()
    if not v:
        return ""
    if "://" not in v:
        v = "https://" + v
    p = urlparse(v)
    scheme = (p.scheme or "https").lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = p.path or "/"
    return urlunsplit((scheme, netloc, path, p.query, ""))


def normalize_key(kind: str, key: str) -> str:
    k = (kind or "asset").strip().lower()
    raw = str(key or "").strip()
    if k == "host":
        return host_of(raw) or raw.lower().rstrip(".")
    if k == "ip":
        return raw.strip("[]").lower()
    if k == "url":
        if "://" in raw or host_of(raw):
            return normalize_url(raw)
        return raw.split("?", 1)[0] or "/"
    if k == "finding":
        return raw.lower()
    if k == "evidence":
        return raw
    return raw.lower()


def classify_value(value, hint: str = "") -> tuple[str, str]:
    """Map a free-form legacy value (+ optional type hint) to (kind, key)."""
    raw = str(value or "").strip()
    hint = (hint or "").strip().lower()
    if hint in KIND_MAP:
        kind = KIND_MAP[hint]
        return kind, normalize_key(kind, raw)
    if _IPV4_RE.match(raw) or (":" in raw and _IPV6_RE.match(raw) and len(raw) > 3):
        return "ip", normalize_key("ip", raw)
    if raw.startswith("/"):
        return "url", normalize_key("url", raw)
    if "://" in raw or ("/" in raw and host_of(raw)):
        return "url", normalize_key("url", raw)
    host = host_of(raw)
    if host and ("." in host or hint in ("domain", "subdomain", "host")):
        return "host", host
    kind = re.sub(r"[^a-z0-9_]+", "_", hint).strip("_") or "asset"
    return kind, normalize_key(kind, raw)


def _criticality_severity(criticality) -> str:
    try:
        c = int(criticality or 0)
    except (TypeError, ValueError):
        return "informational"
    return _RANK_SEVERITY[max(0, min(4, c))]


def _finding_key(asset_ref: str, title: str) -> str:
    host = host_of(asset_ref or "") or str(asset_ref or "").strip().lower()
    return f"{host}|{(title or 'finding').strip().lower()}"


def node_dict(row, sources=None) -> dict:
    out = {
        "id": row.id, "program_id": row.program_id, "kind": row.kind,
        "key": row.key, "label": row.label, "status": row.status,
        "severity": row.severity, "confidence": row.confidence,
        "attributes": _loads(row.extra_data, {}),
        "first_seen": row.first_seen, "last_seen": row.last_seen,
        "created_at": row.created_at, "updated_at": row.updated_at,
    }
    if sources is not None:
        out["sources"] = sources
    return out


def edge_dict(row) -> dict:
    return {
        "id": row.id, "program_id": row.program_id,
        "src_node_id": row.src_node_id, "dst_node_id": row.dst_node_id,
        "relation": row.relation, "confidence": row.confidence,
        "source_module": row.source_module, "source_ref": row.source_ref,
        "attributes": _loads(row.extra_data, {}),
        "created_at": row.created_at, "updated_at": row.updated_at,
    }


def source_dict(row) -> dict:
    return {
        "id": row.id, "node_id": row.node_id, "program_id": row.program_id,
        "source_table": row.source_table, "source_id": row.source_id,
        "source_module": row.source_module, "confidence": row.confidence,
        "attributes": _loads(row.extra_data, {}), "created_at": row.created_at,
    }


class CanonicalGraphStore:
    """Canonical graph reads/writes plus legacy-store projection (sync)."""

    def __init__(self, db):
        self.db = db

    # -- internal helpers -------------------------------------------------------
    def _add_source(self, s, program_id: int, node_id: int, source,
                    confidence: int) -> bool:
        """Insert a provenance row inside an open session; True if new."""
        from sqlalchemy import select

        from .db_models import GraphNodeSource

        if not source:
            return False
        if isinstance(source, dict):
            table = str(source.get("table") or source.get("source_table") or "")
            sid = str(source.get("id") if source.get("id") is not None
                      else source.get("source_id") or "")
            module = str(source.get("module") or source.get("source_module") or "")
            extra = source.get("attributes") or source.get("extra") or {}
            conf = source.get("confidence")
        else:
            table, sid = str(source[0]), str(source[1])
            module, extra, conf = "", {}, None
        if not table or not sid:
            return False
        existing = s.scalar(select(GraphNodeSource).where(
            GraphNodeSource.source_table == table,
            GraphNodeSource.source_id == sid))
        if existing is not None:
            return False
        s.add(GraphNodeSource(
            node_id=int(node_id), program_id=int(program_id),
            source_table=table, source_id=sid, source_module=module,
            confidence=parse_confidence(conf, confidence) if conf is not None else int(confidence),
            extra_data=_dumps(extra or {}), created_at=_now_str()))
        return True

    # -- node writes --------------------------------------------------------------
    def upsert_node(self, program_id: int, kind: str, key: str, *,
                    label: str = "", status: str = "", severity: str = "",
                    confidence=None, attributes: dict | None = None,
                    source=None) -> dict:
        """Create or merge one canonical node. Returns the node dict."""
        from sqlalchemy import select

        from .db_models import GraphNode, GraphNodeSource, _now

        kind = (kind or "asset").strip().lower()
        key = normalize_key(kind, key)
        conf = parse_confidence(confidence, 50) if confidence is not None else None
        sev = normalize_severity(severity) if severity else ""
        with self.db.session() as s:
            row = s.scalar(select(GraphNode).where(
                GraphNode.program_id == int(program_id),
                GraphNode.kind == kind, GraphNode.key == key))
            created = row is None
            if created:
                row = GraphNode(
                    program_id=int(program_id), kind=kind, key=key,
                    label=(label or key)[:512], status=status or "active",
                    severity=sev or "informational",
                    confidence=conf if conf is not None else 50,
                    extra_data=_dumps(attributes or {}),
                    first_seen=_now(), last_seen=_now(),
                    created_at=_now(), updated_at=_now())
                s.add(row)
                s.flush()
            else:
                if conf is not None and conf > (row.confidence or 0):
                    row.confidence = conf
                if sev and severity_rank(sev) > severity_rank(row.severity):
                    row.severity = sev
                if label and not row.label:
                    row.label = label[:512]
                if status:
                    row.status = status
                if attributes:
                    merged = _loads(row.extra_data, {})
                    if not isinstance(merged, dict):
                        merged = {}
                    for k, v in attributes.items():
                        if v is not None and v != "":
                            merged[k] = v
                    row.extra_data = _dumps(merged)
                row.last_seen = _now()
                row.updated_at = _now()
            self._add_source(s, int(program_id), int(row.id), source,
                             conf if conf is not None else 50)
            s.commit()
            sources = [source_dict(r) for r in s.scalars(
                select(GraphNodeSource).where(
                    GraphNodeSource.node_id == row.id).order_by(
                    GraphNodeSource.id)).all()]
            return node_dict(row, sources)

    def get_node(self, node_id: int) -> dict | None:
        from sqlalchemy import select

        from .db_models import GraphNode, GraphNodeSource

        with self.db.session() as s:
            row = s.get(GraphNode, int(node_id))
            if row is None:
                return None
            sources = [source_dict(r) for r in s.scalars(
                select(GraphNodeSource).where(
                    GraphNodeSource.node_id == row.id).order_by(
                    GraphNodeSource.id)).all()]
            return node_dict(row, sources)

    def find_node(self, program_id: int, kind: str, key: str) -> dict | None:
        from sqlalchemy import select

        from .db_models import GraphNode, GraphNodeSource

        kind = (kind or "asset").strip().lower()
        key = normalize_key(kind, key)
        with self.db.session() as s:
            row = s.scalar(select(GraphNode).where(
                GraphNode.program_id == int(program_id),
                GraphNode.kind == kind, GraphNode.key == key))
            if row is None:
                return None
            sources = [source_dict(r) for r in s.scalars(
                select(GraphNodeSource).where(
                    GraphNodeSource.node_id == row.id).order_by(
                    GraphNodeSource.id)).all()]
            return node_dict(row, sources)

    def list_nodes(self, program_id: int, *, kind: str | None = None,
                   severity: str | None = None, limit: int = 100,
                   offset: int = 0) -> list[dict]:
        from sqlalchemy import select

        from .db_models import GraphNode, GraphNodeSource

        with self.db.session() as s:
            q = select(GraphNode).where(GraphNode.program_id == int(program_id))
            if kind:
                q = q.where(GraphNode.kind == kind.strip().lower())
            if severity:
                q = q.where(GraphNode.severity == normalize_severity(severity))
            q = q.order_by(GraphNode.kind, GraphNode.key).limit(
                max(0, int(limit))).offset(max(0, int(offset)))
            out = []
            for row in s.scalars(q).all():
                sources = [source_dict(r) for r in s.scalars(
                    select(GraphNodeSource).where(
                        GraphNodeSource.node_id == row.id).order_by(
                        GraphNodeSource.id)).all()]
                out.append(node_dict(row, sources))
            return out

    def node_sources(self, node_id: int) -> list[dict]:
        from sqlalchemy import select

        from .db_models import GraphNodeSource

        with self.db.session() as s:
            rows = s.scalars(select(GraphNodeSource).where(
                GraphNodeSource.node_id == int(node_id)).order_by(
                GraphNodeSource.id)).all()
            return [source_dict(r) for r in rows]

    # -- edge writes/reads ---------------------------------------------------------
    def add_edge(self, program_id: int, src_node_id: int, dst_node_id: int,
                 relation: str, *, confidence=None, source_module: str = "",
                 source_ref: str = "", attributes: dict | None = None
                 ) -> tuple[dict | None, bool]:
        """Create or merge one edge. Returns (edge_dict, created)."""
        from sqlalchemy import select

        from .db_models import GraphEdge, _now

        if int(src_node_id) == int(dst_node_id):
            return None, False
        conf = parse_confidence(confidence, 50) if confidence is not None else None
        with self.db.session() as s:
            row = s.scalar(select(GraphEdge).where(
                GraphEdge.program_id == int(program_id),
                GraphEdge.src_node_id == int(src_node_id),
                GraphEdge.dst_node_id == int(dst_node_id),
                GraphEdge.relation == relation))
            created = row is None
            if created:
                row = GraphEdge(
                    program_id=int(program_id), src_node_id=int(src_node_id),
                    dst_node_id=int(dst_node_id), relation=relation,
                    confidence=conf if conf is not None else 50,
                    source_module=source_module or "", source_ref=source_ref or "",
                    extra_data=_dumps(attributes or {}),
                    created_at=_now(), updated_at=_now())
                s.add(row)
            else:
                if conf is not None and conf > (row.confidence or 0):
                    row.confidence = conf
                if source_module and not row.source_module:
                    row.source_module = source_module
                if source_ref and not row.source_ref:
                    row.source_ref = source_ref
                if attributes:
                    merged = _loads(row.extra_data, {})
                    if not isinstance(merged, dict):
                        merged = {}
                    for k, v in attributes.items():
                        if v is not None and v != "":
                            merged[k] = v
                    row.extra_data = _dumps(merged)
                row.updated_at = _now()
            s.commit()
            return edge_dict(row), created

    def edges_for(self, node_id: int, *, direction: str = "both",
                  limit: int = 500) -> list[dict]:
        from sqlalchemy import select

        from .db_models import GraphEdge

        with self.db.session() as s:
            nid = int(node_id)
            if direction == "out":
                q = select(GraphEdge).where(GraphEdge.src_node_id == nid)
            elif direction == "in":
                q = select(GraphEdge).where(GraphEdge.dst_node_id == nid)
            else:
                from sqlalchemy import or_

                q = select(GraphEdge).where(or_(
                    GraphEdge.src_node_id == nid, GraphEdge.dst_node_id == nid))
            q = q.order_by(GraphEdge.id).limit(max(0, int(limit)))
            return [edge_dict(r) for r in s.scalars(q).all()]

    def neighbors(self, node_id: int, *, depth: int = 1,
                  max_nodes: int = 500) -> dict:
        """Breadth-first neighborhood (both directions) around a node."""
        depth = max(0, min(int(depth or 1), 6))
        seen: dict[int, dict] = {}
        edges: list[dict] = []
        frontier: deque[tuple[int, int]] = deque()
        start = self.get_node(int(node_id))
        if start is None:
            return {"node": None, "nodes": [], "edges": []}
        seen[start["id"]] = start
        frontier.append((int(node_id), 0))
        edge_ids: set[int] = set()
        while frontier and len(seen) < max_nodes:
            nid, d = frontier.popleft()
            if d >= depth:
                continue
            for e in self.edges_for(nid):
                if e["id"] not in edge_ids:
                    edge_ids.add(e["id"])
                    edges.append(e)
                for other in (e["src_node_id"], e["dst_node_id"]):
                    if other != nid and other not in seen and len(seen) < max_nodes:
                        node = self.get_node(other)
                        if node:
                            seen[other] = node
                            frontier.append((other, d + 1))
        return {"node": start, "nodes": list(seen.values()), "edges": edges}

    def stats(self, program_id: int) -> dict:
        from sqlalchemy import func, select

        from .db_models import GraphEdge, GraphNode, GraphNodeSource

        with self.db.session() as s:
            pid = int(program_id)
            by_kind = {k: c for k, c in s.execute(
                select(GraphNode.kind, func.count(GraphNode.id)).where(
                    GraphNode.program_id == pid).group_by(GraphNode.kind)).all()}
            by_sev = {k: c for k, c in s.execute(
                select(GraphNode.severity, func.count(GraphNode.id)).where(
                    GraphNode.program_id == pid).group_by(
                    GraphNode.severity)).all()}
            n_edges = s.scalar(select(func.count(GraphEdge.id)).where(
                GraphEdge.program_id == pid)) or 0
            n_src = s.scalar(select(func.count(GraphNodeSource.id)).where(
                GraphNodeSource.program_id == pid)) or 0
            return {"program_id": pid, "nodes": sum(by_kind.values()),
                    "edges": int(n_edges), "sources": int(n_src),
                    "by_kind": by_kind, "by_severity": by_sev}

    # -- legacy projection ----------------------------------------------------------
    def _snap(self, s, model, *where) -> list[dict]:
        from sqlalchemy import select

        q = select(model)
        if where:
            q = q.where(*where)
        cols = [attr.key for attr in model.__mapper__.column_attrs]
        return [{c: getattr(r, c) for c in cols} for r in s.scalars(q).all()]

    def sync_program(self, program_id: int) -> dict:
        """Project every legacy store for one program into the graph.

        Idempotent: nodes/edges merge by identity, provenance rows are
        unique by (source_table, source_id). Returns per-table source
        counts plus graph totals.
        """
        from .db_models import (
            AssetRelation,
            CrawlJob,
            CrawlUrl,
            Domain,
            Endpoint,
            EntityResolution,
            Evidence,
            EvidenceLink,
            EvidenceRecord,
            Finding,
            IntelAsset,
            IntelRelationship,
            IpAsset,
            NetworkAsset,
            PortObservation,
            ReconResult,
            ReconSource,
            Scan,
            SecurityCheckRun,
            SecurityEvidence,
            SecurityFinding,
            ServiceFingerprint,
            Subdomain,
            Target,
            TechAsset,
            Technology,
            WebUrl,
        )

        pid = int(program_id)
        counts: Counter = Counter()
        intel_map: dict[int, int] = {}
        finding_map: dict[int, int] = {}
        ev_map: dict[int, int] = {}
        sec_ev_map: dict[int, int] = {}
        weburl_map: dict[int, int] = {}
        cache: dict[tuple[str, str], dict] = {}

        def up(kind, key, **kw):
            ck = (kind, normalize_key(kind, key))
            node = self.upsert_node(pid, kind, key, **kw)
            cache[ck] = node
            return node

        def cached(kind, key, **kw):
            ck = (kind, normalize_key(kind, key))
            if ck in cache and not kw.get("source"):
                return cache[ck]
            return up(kind, key, **kw)

        def asset_node(value, hint="", source=None, **kw):
            kind, key = classify_value(value, hint)
            if not key:
                return None
            return cached(kind, key, source=source, **kw)

        def host_edge_from_url(url: str, url_node_id: int):
            h = host_of(url)
            if h:
                hn = cached("host", h)
                self.add_edge(pid, hn["id"], url_node_id, "serves")

        with self.db.session() as s:
            scan_domains = sorted({r["domain_id"] for r in
                                   self._snap(s, Scan, Scan.program_id == pid)})
            domains = self._snap(s, Domain, Domain.id.in_(scan_domains)) if scan_domains else []
            subs = (self._snap(s, Subdomain, Subdomain.domain_id.in_(scan_domains))
                    if scan_domains else [])
            targets = self._snap(s, Target, Target.program_id == pid)
            target_hosts = {normalize_key("host", t["value"]) for t in targets}
            extra_subs = []
            if target_hosts:
                cand = self._snap(s, Subdomain, Subdomain.host.in_(target_hosts))
                known = {r["id"] for r in subs}
                extra_subs = [r for r in cand if r["id"] not in known]
                dom_by_id = {d["id"]: d for d in domains}
                missing_dom = sorted({r["domain_id"] for r in extra_subs}
                                     - set(dom_by_id))
                if missing_dom:
                    for d in self._snap(s, Domain, Domain.id.in_(missing_dom)):
                        dom_by_id[d["id"]] = d
                        domains.append(d)
            else:
                dom_by_id = {d["id"]: d for d in domains}
            if extra_subs:
                subs = subs + extra_subs
            intels = self._snap(s, IntelAsset, IntelAsset.program_id == pid)
            intelrels = self._snap(s, IntelRelationship, IntelRelationship.program_id == pid)
            entities = self._snap(s, EntityResolution, EntityResolution.program_id == pid)
            netassets = self._snap(s, NetworkAsset, NetworkAsset.program_id == pid)
            ipassets = self._snap(s, IpAsset, IpAsset.program_id == pid)
            portobs = self._snap(s, PortObservation, PortObservation.program_id == pid)
            svcprints = self._snap(s, ServiceFingerprint, ServiceFingerprint.program_id == pid)
            weburls = self._snap(s, WebUrl, WebUrl.program_id == pid)
            crawl_jobs = {r["id"]: r for r in
                          self._snap(s, CrawlJob, CrawlJob.program_id == pid)}
            crawlurls = (self._snap(s, CrawlUrl, CrawlUrl.job_id.in_(list(crawl_jobs)))
                         if crawl_jobs else [])
            endpoints = self._snap(s, Endpoint, Endpoint.program_id == pid)
            assetrels = self._snap(s, AssetRelation, AssetRelation.program_id == pid)
            findings = self._snap(s, Finding, Finding.program_id == pid)
            evidences = self._snap(s, Evidence, Evidence.program_id == pid)
            evidlinks = self._snap(s, EvidenceLink)
            evidrecs = self._snap(s, EvidenceRecord, EvidenceRecord.program_id == pid)
            runs = {r["id"]: r for r in
                    self._snap(s, SecurityCheckRun, SecurityCheckRun.program_id == pid)}
            secfinds_all = self._snap(s, SecurityFinding, SecurityFinding.run_id.in_(list(runs))) if runs else []
            secevs_all = self._snap(s, SecurityEvidence)
            secevs = [r for r in secevs_all
                      if r.get("program_id") == pid
                      or (r.get("check_name") and r.get("run_id") in runs)
                      or (r.get("program_id") is None
                          and r.get("run_id") in runs)]
            techs = {r["id"]: r for r in self._snap(s, Technology)}
            techassets = self._snap(s, TechAsset)
            recon_srcs = {r["id"]: r for r in
                          self._snap(s, ReconSource, ReconSource.program_id == pid)}
            reconresults = (self._snap(s, ReconResult,
                                       ReconResult.source_id.in_(list(recon_srcs)))
                            if recon_srcs else [])

        # domains + subdomains (via scans / target hosts)
        dom_node: dict[int, dict] = {}
        for d in domains:
            n = up("host", d["root"], label=d["root"],
                   source={"table": "domains", "id": d["id"]},
                   attributes={"owner": d.get("owner") or "",
                               "tags": _loads(d.get("tags"), [])})
            dom_node[d["id"]] = n
            counts["domains"] += 1
        for sub in subs:
            n = up("host", sub["host"], label=sub["host"], status=sub.get("status") or "",
                   severity=sub.get("severity") or "",
                   source={"table": "subdomains", "id": sub["id"]},
                   attributes={"service": sub.get("service") or "",
                               "provider": sub.get("provider") or "",
                               "cname_chain": _loads(sub.get("cname_chain"), [])})
            counts["subdomains"] += 1
            dn = dom_node.get(sub["domain_id"])
            if dn and dn["id"] != n["id"]:
                self.add_edge(pid, dn["id"], n["id"], "contains",
                              source_ref=f"subdomains:{sub['id']}")

        # targets (authoritative scope entries)
        for t in targets:
            kind, key = classify_value(t["value"], t.get("type") or "")
            if not key:
                continue
            up(kind, key, label=t["value"], status=t.get("status") or "",
               confidence=100,
               source={"table": "targets", "id": t["id"]},
               attributes={"owner": t.get("owner") or "",
                           "criticality": t.get("criticality") or 0,
                           "tags": _loads(t.get("tags"), []),
                           "type": t.get("type") or ""})
            counts["targets"] += 1

        # intel assets + relationships + entity resolutions
        for a in intels:
            kind, key = classify_value(a.get("normalized_value") or a.get("value"),
                                       a.get("asset_type") or "")
            if not key:
                continue
            n = up(kind, key, label=a.get("label") or a.get("value") or key,
                   status=a.get("status") or "",
                   severity=_criticality_severity(a.get("criticality")),
                   confidence=a.get("confidence"),
                   source={"table": "intel_assets", "id": a["id"],
                           "module": a.get("source_module") or ""},
                   attributes={"asset_type": a.get("asset_type") or "",
                               "value": a.get("value") or "",
                               "criticality": a.get("criticality") or 0,
                               "source_module": a.get("source_module") or "",
                               "application_id": a.get("application_id"),
                               "extra": _loads(a.get("extra_data"), {})})
            intel_map[a["id"]] = n["id"]
            counts["intel_assets"] += 1
        for r in intelrels:
            src, dst = intel_map.get(r["src_asset_id"]), intel_map.get(r["dst_asset_id"])
            if src and dst:
                self.add_edge(pid, src, dst, r.get("relationship_type") or "related_to",
                              confidence=r.get("confidence"),
                              source_module=r.get("source_module") or "",
                              source_ref=f"intel_relationships:{r['id']}")
            counts["intel_relationships"] += 1
        for e in entities:
            kind, key = classify_value(e.get("normalized_value"), e.get("entity_type") or "")
            if not key:
                continue
            n = up(kind, key, confidence=e.get("confidence"),
                   source={"table": "entity_resolutions", "id": e["id"]},
                   attributes={"entity_type": e.get("entity_type") or "",
                               "original_value": e.get("original_value") or "",
                               "aliases": _loads(e.get("aliases"), [])})
            counts["entity_resolutions"] += 1
            canon = intel_map.get(cast(int, e.get("canonical_asset_id")))
            if canon and canon != n["id"]:
                self.add_edge(pid, canon, n["id"], "alias_of",
                              source_ref=f"entity_resolutions:{e['id']}")

        # network layer
        for a in netassets:
            n = asset_node(a.get("asset_value"), a.get("asset_type") or "",
                           source={"table": "network_assets", "id": a["id"]},
                           confidence=a.get("confidence"),
                           attributes={"asn": a.get("asn") or "", "org": a.get("org") or "",
                                       "cloud": a.get("cloud") or "", "cdn": a.get("cdn") or "",
                                       "source": a.get("source") or "",
                                       "meta": _loads(a.get("asset_metadata"), {})})
            if n:
                counts["network_assets"] += 1
        for a in ipassets:
            if a.get("ip"):
                up("ip", a["ip"], label=a["ip"], confidence=80,
                   source={"table": "ip_assets", "id": a["id"],
                           "module": a.get("source") or ""},
                   attributes={"asn": a.get("asn") or "", "org": a.get("org") or "",
                               "ports": _loads(a.get("ports"), []),
                               "services": _loads(a.get("services"), []),
                               "source": a.get("source") or ""})
                counts["ip_assets"] += 1
        for o in portobs:
            an = asset_node(o.get("asset_value"), source=None)
            if not an:
                continue
            svc_key = f"{normalize_key(an['kind'], o.get('asset_value') or '')}:{o.get('port')}/{o.get('protocol') or 'tcp'}"
            sn = up("service", svc_key, confidence=80,
                    source={"table": "port_observations", "id": o["id"],
                            "module": o.get("source") or ""},
                    attributes={"service": o.get("service") or "", "port": o.get("port"),
                                "protocol": o.get("protocol") or "tcp",
                                "ip": o.get("ip") or "", "version": o.get("version") or ""})
            self.add_edge(pid, an["id"], sn["id"], "exposes",
                          source_ref=f"port_observations:{o['id']}")
            counts["port_observations"] += 1
        for f in svcprints:
            an = asset_node(f.get("asset_value"))
            if not an:
                continue
            svc_key = f"{normalize_key(an['kind'], f.get('asset_value') or '')}:{f.get('port')}/{f.get('protocol') or 'tcp'}"
            sn = up("service", svc_key, confidence=f.get("confidence"),
                    source={"table": "service_fingerprints", "id": f["id"],
                            "module": f.get("source") or ""},
                    attributes={"service": f.get("service") or "", "port": f.get("port"),
                                "protocol": f.get("protocol") or "tcp",
                                "version": f.get("version") or ""})
            self.add_edge(pid, an["id"], sn["id"], "exposes",
                          source_ref=f"service_fingerprints:{f['id']}")
            counts["service_fingerprints"] += 1

        # web layer
        for w in weburls:
            n = up("url", w["url"], label=w["url"], confidence=80,
                   source={"table": "web_urls", "id": w["id"],
                           "module": w.get("source") or ""},
                   attributes={"method": w.get("method") or "GET",
                               "status": w.get("status") or 0,
                               "content_type": w.get("content_type") or "",
                               "source": w.get("source") or "",
                               "response_hash": w.get("response_hash") or "",
                               "depth": w.get("depth") or 0})
            weburl_map[w["id"]] = n["id"]
            host_edge_from_url(w["url"], n["id"])
            counts["web_urls"] += 1
        for c in crawlurls:
            n = up("url", c["url"], label=c["url"], confidence=80,
                   source={"table": "crawl_urls", "id": c["id"]},
                   attributes={"method": c.get("method") or "GET",
                               "status": c.get("status") or 0,
                               "content_type": c.get("content_type") or "",
                               "depth": c.get("depth") or 0,
                               "discovered_from": c.get("discovered_from") or "",
                               "body_sha256": c.get("body_sha256") or "",
                               "job_id": c.get("job_id")})
            host_edge_from_url(c["url"], n["id"])
            counts["crawl_urls"] += 1
        for ep in endpoints:
            raw_path = ep.get("path") or ""
            kind, key = classify_value(raw_path, "url") if "://" in raw_path or raw_path.startswith("/") else ("url", raw_path)
            if not key:
                continue
            n = up("url", key, label=raw_path, confidence=80,
                   source={"table": "endpoints", "id": ep["id"],
                           "module": ep.get("source") or ""},
                   attributes={"method": ep.get("method") or "GET",
                               "auth": ep.get("auth") or "unknown",
                               "source": ep.get("source") or "",
                               "params": _loads(ep.get("params"), [])})
            parent = weburl_map.get(cast(int, ep.get("web_url_id")))
            if parent and parent != n["id"]:
                self.add_edge(pid, parent, n["id"], "contains",
                              source_ref=f"endpoints:{ep['id']}")
            elif not parent:
                host_edge_from_url(raw_path, n["id"])
            counts["endpoints"] += 1
        for r in assetrels:
            sn = asset_node(r.get("src_value"), r.get("src_type") or "",
                            source={"table": "asset_relations", "id": r["id"]},
                            confidence=r.get("confidence"))
            dn = asset_node(r.get("dst_value"), r.get("dst_type") or "",
                            confidence=r.get("confidence"))
            if sn and dn:
                self.add_edge(pid, sn["id"], dn["id"], r.get("relation") or "related_to",
                              confidence=r.get("confidence"),
                              source_ref=f"asset_relations:{r['id']}")
            counts["asset_relations"] += 1

        # legacy findings
        for f in findings:
            asset_ref = f.get("target") or f.get("subdomain") or ""
            key = _finding_key(asset_ref, str(f.get("title") or f.get("vuln_class") or f.get("cwe") or ""))
            n = up("finding", key, label=f.get("title") or key,
                   status=f.get("workflow_status") or f.get("status") or "",
                   severity=f.get("severity") or "",
                   confidence=parse_confidence(f.get("confidence"), 50),
                   source={"table": "findings", "id": f["id"]},
                   attributes={"vuln_class": f.get("vuln_class") or "",
                               "cwe": f.get("cwe") or "",
                               "cvss": _loads(f.get("cvss"), {}),
                               "subdomain": f.get("subdomain") or "",
                               "service": f.get("service") or "",
                               "target": f.get("target") or "",
                               "http_status": f.get("http_status"),
                               "workflow_status": f.get("workflow_status") or "",
                               "scan_id": f.get("scan_id")})
            finding_map[f["id"]] = n["id"]
            counts["findings"] += 1
            hn = asset_node(asset_ref) if asset_ref else None
            if hn and hn["id"] != n["id"]:
                self.add_edge(pid, n["id"], hn["id"], "observed_on",
                              source_ref=f"findings:{f['id']}")

        # legacy evidence + links
        for ev in evidences:
            key = ev.get("sha256") or f"path:{ev.get('path') or ev['id']}"
            n = up("evidence", key, label=ev.get("path") or key,
                   source={"table": "evidence", "id": ev["id"]},
                   attributes={"kind": ev.get("kind") or "", "path": ev.get("path") or "",
                               "size": ev.get("size") or 0, "mime": ev.get("mime") or "",
                               "tags": _loads(ev.get("tags"), []),
                               "meta": _loads(ev.get("meta"), {})})
            ev_map[ev["id"]] = n["id"]
            counts["evidence"] += 1
        for link in evidlinks:
            fn, en = finding_map.get(link["finding_id"]), ev_map.get(link["evidence_id"])
            if fn and en:
                self.add_edge(pid, fn, en, "evidenced_by",
                              source_ref=f"evidence_links:{link['id']}")
            counts["evidence_links"] += 1

        # security evidence, then security findings (evidence edges need the map)
        for ev in secevs:
            raw = ev.get("raw_data") or ""
            key = (hashlib.sha256(raw.encode()).hexdigest() if raw
                   else f"security_evidence:{ev['id']}")
            n = up("evidence", key, label=ev.get("url") or ev.get("asset") or key,
                   severity=ev.get("severity") or "",
                   confidence=ev.get("confidence"),
                   source={"table": "security_evidence", "id": ev["id"],
                           "module": ev.get("source") or ""},
                   attributes={"check_name": ev.get("check_name") or "",
                               "asset": ev.get("asset") or "", "url": ev.get("url") or "",
                               "source": ev.get("source") or "",
                               "description": (ev.get("description") or "")[:1000],
                               "parsed": _loads(ev.get("parsed_data"), {})})
            sec_ev_map[ev["id"]] = n["id"]
            counts["security_evidence"] += 1
            an = asset_node(ev.get("asset")) if ev.get("asset") else None
            if an and an["id"] != n["id"]:
                self.add_edge(pid, an["id"], n["id"], "evidenced_by",
                              source_ref=f"security_evidence:{ev['id']}")
        for f in secfinds_all:
            run = runs.get(f["run_id"]) or {}
            key = _finding_key(f.get("asset") or f.get("endpoint") or "", str(f.get("title") or f.get("cwe") or ""))
            n = up("finding", key, label=f.get("title") or key,
                   status=f.get("workflow_status") or "",
                   severity=f.get("severity") or "",
                   confidence=f.get("confidence"),
                   source={"table": "security_findings", "id": f["id"]},
                   attributes={"cwe": f.get("cwe") or "", "cvss": f.get("cvss") or "",
                               "asset": f.get("asset") or "",
                               "endpoint": f.get("endpoint") or "",
                               "check_name": run.get("check_name") or "",
                               "run_id": f.get("run_id"),
                               "description": (f.get("description") or "")[:1000]})
            counts["security_findings"] += 1
            ref = f.get("asset") or f.get("endpoint") or ""
            hn = asset_node(ref) if ref else None
            if hn and hn["id"] != n["id"]:
                self.add_edge(pid, n["id"], hn["id"], "observed_on",
                              source_ref=f"security_findings:{f['id']}")
            en = sec_ev_map.get(cast(int, f.get("evidence_id")))
            if en and en != n["id"]:
                self.add_edge(pid, n["id"], en, "evidenced_by",
                              source_ref=f"security_findings:{f['id']}")
            if f.get("finding_id") in finding_map:
                ln = finding_map[f["finding_id"]]
                if ln != n["id"]:
                    self.add_edge(pid, n["id"], ln, "related_to",
                                  source_ref=f"security_findings:{f['id']}")

        # evidence records (linked to intel assets / legacy findings)
        for ev in evidrecs:
            key = (ev.get("content_hash")
                   or f"{ev.get('evidence_type')}:{ev.get('source_url') or ev.get('title') or ev['id']}")
            n = up("evidence", key, label=ev.get("title") or key,
                   source={"table": "evidence_records", "id": ev["id"],
                           "module": ev.get("source_module") or ""},
                   attributes={"evidence_type": ev.get("evidence_type") or "",
                               "title": ev.get("title") or "",
                               "source_module": ev.get("source_module") or "",
                               "source_url": ev.get("source_url") or "",
                               "tags": _loads(ev.get("tags"), []),
                               "extra": _loads(ev.get("extra_data"), {})})
            counts["evidence_records"] += 1
            an = intel_map.get(cast(int, ev.get("asset_id")))
            if an and an != n["id"]:
                self.add_edge(pid, an, n["id"], "evidenced_by",
                              source_ref=f"evidence_records:{ev['id']}",
                              source_module=ev.get("source_module") or "")
            fn = finding_map.get(cast(int, ev.get("finding_id")))
            if fn and fn != n["id"]:
                self.add_edge(pid, fn, n["id"], "evidenced_by",
                              source_ref=f"evidence_records:{ev['id']}",
                              source_module=ev.get("source_module") or "")

        # technologies used by intel assets
        for ta in techassets:
            asset_node_id = intel_map.get(cast(int, ta.get("asset_id")))
            tech = techs.get(ta.get("technology_id")) or {}
            if not asset_node_id or not tech.get("name"):
                continue
            tn = up("technology", tech["name"], label=tech["name"],
                    severity=tech.get("risk") or "", confidence=tech.get("confidence"),
                    source={"table": "tech_assets", "id": ta["id"],
                            "module": tech.get("source") or ""},
                    attributes={"category": tech.get("category") or "",
                                "version": tech.get("version") or "",
                                "source": tech.get("source") or "",
                                "evidence": (ta.get("evidence") or "")[:1000]})
            self.add_edge(pid, asset_node_id, tn["id"], "uses",
                          source_ref=f"tech_assets:{ta['id']}")
            counts["tech_assets"] += 1

        # recon results
        for r in reconresults:
            recon_src = recon_srcs.get(cast(int, r.get("source_id"))) or {}
            n = asset_node(r.get("asset_value"),
                           source={"table": "recon_results", "id": r["id"],
                                   "module": recon_src.get("kind") or ""},
                           confidence=parse_confidence(r.get("confidence"), 50),
                           attributes={"source_kind": recon_src.get("kind") or "",
                                       "query": recon_src.get("query") or ""})
            if n:
                counts["recon_results"] += 1

        totals = self.stats(pid)
        return {"program_id": pid, "sources": dict(counts),
                "nodes": totals["nodes"], "edges": totals["edges"],
                "graph_sources": totals["sources"],
                "by_kind": totals["by_kind"], "by_severity": totals["by_severity"]}

    def sync_all_programs(self) -> list[dict]:
        from sqlalchemy import select

        from .db_models import Program

        with self.db.session() as s:
            pids = [int(r) for r in s.scalars(select(Program.id)).all()]
        return [self.sync_program(pid) for pid in pids]


def _now_str() -> str:
    from .db_models import _now

    return _now()


__all__ = [
    "KIND_MAP",
    "SEVERITY_RANK",
    "CanonicalGraphStore",
    "classify_value",
    "normalize_key",
    "normalize_severity",
    "normalize_url",
    "parse_confidence",
]
