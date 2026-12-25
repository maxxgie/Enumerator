"""Attack Surface Intelligence Graph and Relationship Analysis Layer.

Connects all discovered information into a unified attack surface model.
Allows understanding of how assets relate, how technologies connect, where
risks exist, which assets are important, and how findings affect the environment.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.attack_surface_graph")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class NodeType(str, Enum):
    ORGANIZATION = "organization"
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP_ADDRESS = "ip_address"
    SERVICE = "service"
    TECHNOLOGY = "technology"
    ENDPOINT = "endpoint"
    FINDING = "finding"
    PORT = "port"
    CERTIFICATE = "certificate"
    URL = "url"


class EdgeType(str, Enum):
    HAS_SUBDOMAIN = "has_subdomain"
    RESOLVES_TO = "resolves_to"
    RUNS_SERVICE = "runs_service"
    USES_TECHNOLOGY = "uses_technology"
    HAS_ENDPOINT = "has_endpoint"
    HAS_FINDING = "has_finding"
    HAS_PORT = "has_port"
    HAS_CERTIFICATE = "has_certificate"
    BELONGS_TO = "belongs_to"
    CONNECTS_TO = "connects_to"
    DEPENDS_ON = "depends_on"
    EXPOSES = "exposes"
    AFFECTS = "affects"


class NodeImportance(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ---------------------------------------------------------------------------
# Graph node
# ---------------------------------------------------------------------------

@dataclass
class GraphNode:
    """A node in the attack surface graph."""

    node_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    node_type: NodeType = NodeType.DOMAIN
    label: str = ""
    value: str = ""
    properties: Dict[str, Any] = field(default_factory=dict)
    importance_score: float = 0.0
    risk_score: float = 0.0
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type.value,
            "label": self.label,
            "value": self.value,
            "properties": dict(self.properties),
            "importance_score": self.importance_score,
            "risk_score": self.risk_score,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "metadata": dict(self.metadata),
        }

    def update_seen(self) -> None:
        self.last_seen = time.monotonic()


# ---------------------------------------------------------------------------
# Graph edge
# ---------------------------------------------------------------------------

@dataclass
class GraphEdge:
    """An edge (relationship) in the attack surface graph."""

    edge_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str = ""
    target_id: str = ""
    edge_type: EdgeType = EdgeType.CONNECTS_TO
    weight: float = 1.0
    properties: Dict[str, Any] = field(default_factory=dict)
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    confidence: float = 1.0

    def to_dict(self) -> dict:
        return {
            "edge_id": self.edge_id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "weight": self.weight,
            "properties": dict(self.properties),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "confidence": self.confidence,
        }


# ---------------------------------------------------------------------------
# Graph path
# ---------------------------------------------------------------------------

@dataclass
class AttackPath:
    """An attack path through the graph."""

    path_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    nodes: List[str] = field(default_factory=list)  # node IDs
    edges: List[str] = field(default_factory=list)  # edge IDs
    risk_score: float = 0.0
    description: str = ""
    severity: str = "medium"
    length: int = 0

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "nodes": list(self.nodes),
            "edges": list(self.edges),
            "risk_score": self.risk_score,
            "description": self.description,
            "severity": self.severity,
            "length": self.length,
        }


# ---------------------------------------------------------------------------
# Graph snapshot (for historical tracking)
# ---------------------------------------------------------------------------

@dataclass
class GraphSnapshot:
    """A snapshot of the graph at a point in time."""

    snapshot_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.monotonic)
    node_count: int = 0
    edge_count: int = 0
    node_ids: Set[str] = field(default_factory=set)
    edge_ids: Set[str] = field(default_factory=set)
    label: str = ""

    def to_dict(self) -> dict:
        return {
            "snapshot_id": self.snapshot_id,
            "timestamp": self.timestamp,
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "label": self.label,
        }


@dataclass
class GraphDiff:
    """Difference between two graph snapshots."""

    added_nodes: List[str] = field(default_factory=list)
    removed_nodes: List[str] = field(default_factory=list)
    added_edges: List[str] = field(default_factory=list)
    removed_edges: List[str] = field(default_factory=list)
    node_count_delta: int = 0
    edge_count_delta: int = 0

    def to_dict(self) -> dict:
        return {
            "added_nodes": list(self.added_nodes),
            "removed_nodes": list(self.removed_nodes),
            "added_edges": list(self.added_edges),
            "removed_edges": list(self.removed_edges),
            "node_count_delta": self.node_count_delta,
            "edge_count_delta": self.edge_count_delta,
        }

    def summary_text(self) -> str:
        lines = [
            f"Nodes: {self.node_count_delta:+d} ({len(self.added_nodes)} added, {len(self.removed_nodes)} removed)",
            f"Edges: {self.edge_count_delta:+d} ({len(self.added_edges)} added, {len(self.removed_edges)} removed)",
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Attack surface graph
# ---------------------------------------------------------------------------

class AttackSurfaceGraph:
    """Unified attack surface graph with relationship analysis."""

    def __init__(self):
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: Dict[str, GraphEdge] = {}
        self._adjacency: Dict[str, Set[str]] = defaultdict(set)  # node_id -> set of edge_ids
        self._reverse_adjacency: Dict[str, Set[str]] = defaultdict(set)
        self._node_index: Dict[str, Set[str]] = defaultdict(set)  # value -> set of node_ids
        self._lock = threading.RLock()
        self._snapshots: List[GraphSnapshot] = []
        self._max_snapshots = 100

    # -- node management --

    def add_node(self, node: GraphNode) -> str:
        """Add a node. Returns node_id. Updates if exists."""
        with self._lock:
            existing = self._find_node_by_value(node.value, node.node_type)
            if existing:
                existing.update_seen()
                existing.properties.update(node.properties)
                if node.importance_score > existing.importance_score:
                    existing.importance_score = node.importance_score
                if node.risk_score > existing.risk_score:
                    existing.risk_score = node.risk_score
                return existing.node_id

            self._nodes[node.node_id] = node
            self._node_index[node.value].add(node.node_id)
            return node.node_id

    def _find_node_by_value(self, value: str, node_type: NodeType) -> Optional[GraphNode]:
        for nid in self._node_index.get(value, set()):
            n = self._nodes.get(nid)
            if n and n.node_type == node_type:
                return n
        return None

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        with self._lock:
            return self._nodes.get(node_id)

    def get_node_by_value(self, value: str, node_type: Optional[NodeType] = None) -> Optional[GraphNode]:
        with self._lock:
            for nid in self._node_index.get(value, set()):
                n = self._nodes.get(nid)
                if n and (node_type is None or n.node_type == node_type):
                    return n
            return None

    def remove_node(self, node_id: str) -> bool:
        with self._lock:
            if node_id not in self._nodes:
                return False
            # remove connected edges
            edges_to_remove = set(self._adjacency.get(node_id, set())) | set(self._reverse_adjacency.get(node_id, set()))
            for eid in edges_to_remove:
                self._remove_edge_internal(eid)
            del self._nodes[node_id]
            # clean index
            for val, nids in list(self._node_index.items()):
                nids.discard(node_id)
                if not nids:
                    del self._node_index[val]
            return True

    def list_nodes(self, node_type: Optional[NodeType] = None) -> List[GraphNode]:
        with self._lock:
            nodes = list(self._nodes.values())
        if node_type:
            nodes = [n for n in nodes if n.node_type == node_type]
        return nodes

    def node_count(self) -> int:
        with self._lock:
            return len(self._nodes)

    # -- edge management --

    def add_edge(self, edge: GraphEdge) -> str:
        """Add an edge. Returns edge_id. Updates if exists."""
        with self._lock:
            # check for existing edge between same nodes and type
            existing = self._find_edge(edge.source_id, edge.target_id, edge.edge_type)
            if existing:
                existing.update_seen() if hasattr(existing, "update_seen") else None
                existing.last_seen = time.monotonic()
                existing.weight = max(existing.weight, edge.weight)
                existing.confidence = max(existing.confidence, edge.confidence)
                existing.properties.update(edge.properties)
                return existing.edge_id

            # ensure nodes exist
            if edge.source_id not in self._nodes or edge.target_id not in self._nodes:
                logger.warning("edge references non-existent node")
                return ""

            self._edges[edge.edge_id] = edge
            self._adjacency[edge.source_id].add(edge.edge_id)
            self._reverse_adjacency[edge.target_id].add(edge.edge_id)
            return edge.edge_id

    def _find_edge(self, source_id: str, target_id: str, edge_type: EdgeType) -> Optional[GraphEdge]:
        for eid in self._adjacency.get(source_id, set()):
            e = self._edges.get(eid)
            if e and e.target_id == target_id and e.edge_type == edge_type:
                return e
        return None

    def get_edge(self, edge_id: str) -> Optional[GraphEdge]:
        with self._lock:
            return self._edges.get(edge_id)

    def remove_edge(self, edge_id: str) -> bool:
        with self._lock:
            return self._remove_edge_internal(edge_id)

    def _remove_edge_internal(self, edge_id: str) -> bool:
        edge = self._edges.get(edge_id)
        if edge is None:
            return False
        self._adjacency[edge.source_id].discard(edge_id)
        self._reverse_adjacency[edge.target_id].discard(edge_id)
        del self._edges[edge_id]
        return True

    def list_edges(self, edge_type: Optional[EdgeType] = None) -> List[GraphEdge]:
        with self._lock:
            edges = list(self._edges.values())
        if edge_type:
            edges = [e for e in edges if e.edge_type == edge_type]
        return edges

    def edge_count(self) -> int:
        with self._lock:
            return len(self._edges)

    # -- traversal --

    def get_neighbors(self, node_id: str, edge_type: Optional[EdgeType] = None,
                      direction: str = "out") -> List[GraphNode]:
        """Get neighboring nodes. direction: 'out', 'in', 'both'."""
        with self._lock:
            result_ids = set()
            if direction in ("out", "both"):
                for eid in self._adjacency.get(node_id, set()):
                    e = self._edges.get(eid)
                    if e and (edge_type is None or e.edge_type == edge_type):
                        result_ids.add(e.target_id)
            if direction in ("in", "both"):
                for eid in self._reverse_adjacency.get(node_id, set()):
                    e = self._edges.get(eid)
                    if e and (edge_type is None or e.edge_type == edge_type):
                        result_ids.add(e.source_id)
            return [self._nodes[nid] for nid in result_ids if nid in self._nodes]

    def get_edges_for_node(self, node_id: str, direction: str = "out") -> List[GraphEdge]:
        with self._lock:
            result = []
            if direction in ("out", "both"):
                for eid in self._adjacency.get(node_id, set()):
                    e = self._edges.get(eid)
                    if e:
                        result.append(e)
            if direction in ("in", "both"):
                for eid in self._reverse_adjacency.get(node_id, set()):
                    e = self._edges.get(eid)
                    if e:
                        result.append(e)
            return result

    def get_subgraph(self, node_ids: Set[str], depth: int = 1) -> Tuple[List[GraphNode], List[GraphEdge]]:
        """Get a subgraph around the given nodes up to depth."""
        with self._lock:
            visited_nodes = set(node_ids)
            visited_edges = set()
            frontier = set(node_ids)
            for _ in range(depth):
                next_frontier = set()
                for nid in frontier:
                    for eid in self._adjacency.get(nid, set()) | self._reverse_adjacency.get(nid, set()):
                        e = self._edges.get(eid)
                        if e:
                            visited_edges.add(eid)
                            for target in (e.source_id, e.target_id):
                                if target not in visited_nodes:
                                    visited_nodes.add(target)
                                    next_frontier.add(target)
                frontier = next_frontier
            nodes = [self._nodes[nid] for nid in visited_nodes if nid in self._nodes]
            edges = [self._edges[eid] for eid in visited_edges if eid in self._edges]
            return nodes, edges

    def find_path(self, source_id: str, target_id: str) -> Optional[List[str]]:
        """BFS shortest path between two nodes. Returns list of node IDs."""
        with self._lock:
            if source_id not in self._nodes or target_id not in self._nodes:
                return None
            if source_id == target_id:
                return [source_id]
            visited = {source_id}
            queue = deque([(source_id, [source_id])])
            while queue:
                current, path = queue.popleft()
                for eid in self._adjacency.get(current, set()):
                    e = self._edges.get(eid)
                    if e:
                        neighbor = e.target_id
                        if neighbor == target_id:
                            return path + [neighbor]
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append((neighbor, path + [neighbor]))
            return None

    # -- attack path analysis --

    def find_attack_paths(self, min_risk: float = 50.0, max_depth: int = 6) -> List[AttackPath]:
        """Find high-risk attack paths through the graph."""
        paths = []
        with self._lock:
            # start from internet-exposed nodes (domains, IPs with external exposure)
            start_nodes = []
            for n in self._nodes.values():
                if n.node_type in (NodeType.DOMAIN, NodeType.SUBDOMAIN, NodeType.IP_ADDRESS):
                    if n.properties.get("exposed", False) or n.properties.get("internet_facing", False):
                        start_nodes.append(n.node_id)
            # if no exposed nodes, use all domain/subdomain nodes
            if not start_nodes:
                start_nodes = [n.node_id for n in self._nodes.values()
                               if n.node_type in (NodeType.DOMAIN, NodeType.SUBDOMAIN)]
            # Limit start nodes to avoid combinatorial explosion
            start_nodes = start_nodes[:20]

            for start in start_nodes:
                # DFS to find paths ending at findings
                self._dfs_attack_paths(start, [], set(), paths, min_risk, max_depth)
                if len(paths) >= 100:
                    break

        # deduplicate and sort by risk
        seen = set()
        unique = []
        for p in paths:
            key = tuple(p.nodes)
            if key not in seen:
                seen.add(key)
                unique.append(p)
        unique.sort(key=lambda p: p.risk_score, reverse=True)
        return unique[:50]  # limit

    def _dfs_attack_paths(self, current_id: str, path_nodes: List[str],
                          visited: Set[str], results: List[AttackPath],
                          min_risk: float, max_depth: int) -> None:
        if len(path_nodes) >= max_depth:
            return
        if current_id in visited:
            return
        visited.add(current_id)
        path_nodes = path_nodes + [current_id]

        node = self._nodes.get(current_id)
        if node and node.node_type == NodeType.FINDING:
            # found a path ending at a finding
            risk = self._calculate_path_risk(path_nodes)
            if risk >= min_risk:
                path = AttackPath(
                    nodes=list(path_nodes),
                    risk_score=risk,
                    description=self._describe_path(path_nodes),
                    severity=self._risk_to_severity(risk),
                    length=len(path_nodes),
                )
                results.append(path)

        for eid in self._adjacency.get(current_id, set()):
            e = self._edges.get(eid)
            if e:
                self._dfs_attack_paths(e.target_id, path_nodes, visited.copy(), results, min_risk, max_depth)

    def _calculate_path_risk(self, node_ids: List[str]) -> float:
        risk = 0.0
        for nid in node_ids:
            n = self._nodes.get(nid)
            if n:
                risk += n.risk_score * 0.3
                if n.node_type == NodeType.FINDING:
                    risk += n.properties.get("severity_weight", 10)
        # exposure bonus
        for nid in node_ids:
            n = self._nodes.get(nid)
            if n and n.properties.get("exposed", False):
                risk += 10
        return min(100.0, risk)

    def _describe_path(self, node_ids: List[str]) -> str:
        labels = []
        for nid in node_ids:
            n = self._nodes.get(nid)
            if n:
                labels.append(f"{n.node_type.value}:{n.label or n.value}")
        return " → ".join(labels)

    def _risk_to_severity(self, risk: float) -> str:
        if risk >= 80:
            return "critical"
        elif risk >= 60:
            return "high"
        elif risk >= 40:
            return "medium"
        elif risk >= 20:
            return "low"
        return "info"

    # -- asset importance scoring --

    def calculate_importance(self, node_id: str) -> float:
        """Calculate importance score for a node."""
        with self._lock:
            node = self._nodes.get(node_id)
            if not node:
                return 0.0

            score = 0.0
            # connection count
            conn_count = len(self._adjacency.get(node_id, set())) + len(self._reverse_adjacency.get(node_id, set()))
            score += min(30, conn_count * 3)

            # exposure
            if node.properties.get("exposed", False) or node.properties.get("internet_facing", False):
                score += 25

            # findings connected
            finding_neighbors = self.get_neighbors(node_id, edge_type=EdgeType.HAS_FINDING, direction="out")
            if not finding_neighbors:
                finding_neighbors = self.get_neighbors(node_id, edge_type=EdgeType.HAS_FINDING, direction="in")
            score += min(20, len(finding_neighbors) * 5)

            # sensitive technology
            tech_neighbors = self.get_neighbors(node_id, edge_type=EdgeType.USES_TECHNOLOGY, direction="out")
            sensitive_techs = {"admin", "auth", "database", "login", "api"}
            for t in tech_neighbors:
                if any(s in t.label.lower() or s in t.value.lower() for s in sensitive_techs):
                    score += 10

            # node type bonus
            type_bonus = {
                NodeType.DOMAIN: 5,
                NodeType.SUBDOMAIN: 3,
                NodeType.IP_ADDRESS: 5,
                NodeType.SERVICE: 5,
                NodeType.ENDPOINT: 3,
                NodeType.FINDING: 0,
            }
            score += type_bonus.get(node.node_type, 0)

            # business importance
            if node.properties.get("business_critical", False):
                score += 20
            if node.properties.get("production", False):
                score += 15

            score = min(100.0, score)
            node.importance_score = score
            return score

    def calculate_all_importance(self) -> None:
        """Calculate importance for all nodes (batched under single lock)."""
        with self._lock:
            node_ids = list(self._nodes.keys())
            for nid in node_ids:
                node = self._nodes.get(nid)
                if not node:
                    continue
                score = 0.0
                conn_count = len(self._adjacency.get(nid, set())) + len(self._reverse_adjacency.get(nid, set()))
                score += min(30, conn_count * 3)
                if node.properties.get("exposed", False) or node.properties.get("internet_facing", False):
                    score += 25
                # findings connected
                finding_count = 0
                for eid in self._adjacency.get(nid, set()) | self._reverse_adjacency.get(nid, set()):
                    e = self._edges.get(eid)
                    if e and e.edge_type == EdgeType.HAS_FINDING:
                        finding_count += 1
                score += min(20, finding_count * 5)
                tech_neighbors = []
                for eid in self._adjacency.get(nid, set()):
                    e = self._edges.get(eid)
                    if e and e.edge_type == EdgeType.USES_TECHNOLOGY:
                        tn = self._nodes.get(e.target_id)
                        if tn:
                            tech_neighbors.append(tn)
                sensitive_techs = {"admin", "auth", "database", "login", "api"}
                for t in tech_neighbors:
                    if any(s in t.label.lower() or s in t.value.lower() for s in sensitive_techs):
                        score += 10
                type_bonus = {
                    NodeType.DOMAIN: 5, NodeType.SUBDOMAIN: 3, NodeType.IP_ADDRESS: 5,
                    NodeType.SERVICE: 5, NodeType.ENDPOINT: 3, NodeType.FINDING: 0,
                }
                score += type_bonus.get(node.node_type, 0)
                if node.properties.get("business_critical", False):
                    score += 20
                if node.properties.get("production", False):
                    score += 15
                node.importance_score = min(100.0, score)

    # -- risk propagation --

    def propagate_risk(self) -> None:
        """Propagate risk scores through the graph (multi-source BFS)."""
        with self._lock:
            # initialize: findings have their own risk, others 0
            for n in self._nodes.values():
                if n.node_type != NodeType.FINDING:
                    n.risk_score = n.risk_score * 0.5  # decay existing

            # multi-source BFS from all findings at once
            visited: set = set()
            queue = deque()
            for fn in self._nodes.values():
                if fn.node_type == NodeType.FINDING:
                    finding_risk = fn.properties.get("risk_score", fn.risk_score or 50)
                    visited.add(fn.node_id)
                    queue.append((fn.node_id, finding_risk))

            while queue:
                current, risk = queue.popleft()
                if risk < 5:
                    continue
                node = self._nodes.get(current)
                if node:
                    node.risk_score = max(node.risk_score, risk)
                for eid in self._adjacency.get(current, set()) | self._reverse_adjacency.get(current, set()):
                    e = self._edges.get(eid)
                    if e:
                        neighbor = e.target_id if e.source_id == current else e.source_id
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append((neighbor, risk * 0.7))

    # -- graph queries --

    def query_by_value(self, value: str) -> List[GraphNode]:
        """Find nodes by value (partial match)."""
        with self._lock:
            results = []
            for n in self._nodes.values():
                if value.lower() in n.value.lower() or value.lower() in n.label.lower():
                    results.append(n)
            return results

    def query_by_type(self, node_type: NodeType) -> List[GraphNode]:
        return self.list_nodes(node_type)

    def query_neighbors_of_type(self, node_id: str, neighbor_type: NodeType) -> List[GraphNode]:
        neighbors = self.get_neighbors(node_id, direction="both")
        return [n for n in neighbors if n.node_type == neighbor_type]

    def get_connected_components(self) -> List[Set[str]]:
        """Find connected components in the graph."""
        with self._lock:
            visited = set()
            components = []
            for nid in self._nodes:
                if nid in visited:
                    continue
                # BFS
                component = set()
                queue = deque([nid])
                visited.add(nid)
                while queue:
                    current = queue.popleft()
                    component.add(current)
                    for eid in self._adjacency.get(current, set()) | self._reverse_adjacency.get(current, set()):
                        e = self._edges.get(eid)
                        if e:
                            for target in (e.source_id, e.target_id):
                                if target not in visited and target in self._nodes:
                                    visited.add(target)
                                    queue.append(target)
                components.append(component)
            return components

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            by_type = {}
            for n in self._nodes.values():
                by_type[n.node_type.value] = by_type.get(n.node_type.value, 0) + 1
            by_edge = {}
            for e in self._edges.values():
                by_edge[e.edge_type.value] = by_edge.get(e.edge_type.value, 0) + 1
            return {
                "node_count": len(self._nodes),
                "edge_count": len(self._edges),
                "nodes_by_type": by_type,
                "edges_by_type": by_edge,
                "connected_components": len(self.get_connected_components()),
                "avg_importance": round(
                    sum(n.importance_score for n in self._nodes.values()) / len(self._nodes), 1
                ) if self._nodes else 0.0,
                "max_risk": max((n.risk_score for n in self._nodes.values()), default=0.0),
            }

    # -- historical tracking --

    def take_snapshot(self, label: str = "") -> str:
        """Take a snapshot of the current graph state."""
        with self._lock:
            snapshot = GraphSnapshot(
                node_count=len(self._nodes),
                edge_count=len(self._edges),
                node_ids=set(self._nodes.keys()),
                edge_ids=set(self._edges.keys()),
                label=label,
            )
            self._snapshots.append(snapshot)
            if len(self._snapshots) > self._max_snapshots:
                self._snapshots = self._snapshots[-self._max_snapshots // 2:]
            return snapshot.snapshot_id

    def get_snapshots(self) -> List[GraphSnapshot]:
        with self._lock:
            return list(self._snapshots)

    def diff_snapshots(self, older_id: str, newer_id: str) -> Optional[GraphDiff]:
        """Compare two snapshots."""
        with self._lock:
            older = None
            newer = None
            for s in self._snapshots:
                if s.snapshot_id == older_id:
                    older = s
                if s.snapshot_id == newer_id:
                    newer = s
            if older is None or newer is None:
                return None
            diff = GraphDiff(
                added_nodes=list(newer.node_ids - older.node_ids),
                removed_nodes=list(older.node_ids - newer.node_ids),
                added_edges=list(newer.edge_ids - older.edge_ids),
                removed_edges=list(older.edge_ids - newer.edge_ids),
                node_count_delta=newer.node_count - older.node_count,
                edge_count_delta=newer.edge_count - older.edge_count,
            )
            return diff

    def get_latest_diff(self) -> Optional[GraphDiff]:
        """Diff the last two snapshots."""
        with self._lock:
            if len(self._snapshots) < 2:
                return None
            return self.diff_snapshots(
                self._snapshots[-2].snapshot_id,
                self._snapshots[-1].snapshot_id,
            )

    # -- export --

    def export_json(self) -> str:
        with self._lock:
            data = {
                "nodes": [n.to_dict() for n in self._nodes.values()],
                "edges": [e.to_dict() for e in self._edges.values()],
                "stats": self.get_stats(),
            }
            return json.dumps(data, indent=2, default=str)

    def export_dot(self) -> str:
        """Export as DOT format for Graphviz."""
        lines = ["digraph AttackSurface {"]
        lines.append("  rankdir=LR;")
        with self._lock:
            for n in self._nodes.values():
                label = n.label or n.value
                color = {
                    NodeType.FINDING: "red",
                    NodeType.DOMAIN: "blue",
                    NodeType.SUBDOMAIN: "lightblue",
                    NodeType.IP_ADDRESS: "green",
                    NodeType.SERVICE: "orange",
                    NodeType.TECHNOLOGY: "purple",
                    NodeType.ENDPOINT: "gray",
                }.get(n.node_type, "black")
                lines.append(f'  "{n.node_id}" [label="{label}", color={color}, style=filled];')
            for e in self._edges.values():
                lines.append(f'  "{e.source_id}" -> "{e.target_id}" [label="{e.edge_type.value}"];')
        lines.append("}")
        return "\n".join(lines)

    # -- bulk operations --

    def clear(self) -> None:
        with self._lock:
            self._nodes.clear()
            self._edges.clear()
            self._adjacency.clear()
            self._reverse_adjacency.clear()
            self._node_index.clear()

    def merge_graph(self, other: "AttackSurfaceGraph") -> None:
        """Merge another graph into this one."""
        with self._lock:
            for n in other.list_nodes():
                self.add_node(GraphNode(**{k: v for k, v in n.to_dict().items()
                                           if k not in ("node_id", "first_seen", "last_seen")}))
            for e in other.list_edges():
                self.add_edge(GraphEdge(
                    source_id=e.source_id,
                    target_id=e.target_id,
                    edge_type=e.edge_type,
                    weight=e.weight,
                    properties=e.properties,
                    confidence=e.confidence,
                ))


# ---------------------------------------------------------------------------
# Relationship builder (auto-discovery)
# ---------------------------------------------------------------------------

class RelationshipBuilder:
    """Automatically discover relationships from normalized intelligence."""

    def __init__(self, graph: AttackSurfaceGraph):
        self.graph = graph

    def add_domain(self, domain: str, parent: Optional[str] = None,
                   properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        node_type = NodeType.DOMAIN if "." in domain and domain.count(".") <= 2 else NodeType.SUBDOMAIN
        # heuristic: if has more than 2 dots, it's a subdomain
        if domain.count(".") > 2:
            node_type = NodeType.SUBDOMAIN
        node = GraphNode(node_type=node_type, label=domain, value=domain, properties=props)
        nid = self.graph.add_node(node)
        if parent:
            parent_node = self.graph.get_node_by_value(parent)
            if parent_node:
                edge = GraphEdge(source_id=parent_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_SUBDOMAIN, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_ip(self, ip: str, domain: Optional[str] = None,
               properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        node = GraphNode(node_type=NodeType.IP_ADDRESS, label=ip, value=ip, properties=props)
        nid = self.graph.add_node(node)
        if domain:
            domain_node = self.graph.get_node_by_value(domain)
            if domain_node:
                edge = GraphEdge(source_id=domain_node.node_id, target_id=nid,
                                 edge_type=EdgeType.RESOLVES_TO, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_service(self, name: str, port: int, ip: Optional[str] = None,
                    properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        props["port"] = port
        node = GraphNode(node_type=NodeType.SERVICE, label=f"{name}:{port}", value=f"{name}:{port}", properties=props)
        nid = self.graph.add_node(node)
        if ip:
            ip_node = self.graph.get_node_by_value(ip)
            if ip_node:
                edge = GraphEdge(source_id=ip_node.node_id, target_id=nid,
                                 edge_type=EdgeType.RUNS_SERVICE, confidence=1.0)
                self.graph.add_edge(edge)
        # also create port node
        port_node = GraphNode(node_type=NodeType.PORT, label=str(port), value=str(port), properties={"port": port})
        pid = self.graph.add_node(port_node)
        edge = GraphEdge(source_id=nid, target_id=pid, edge_type=EdgeType.HAS_PORT, confidence=1.0)
        self.graph.add_edge(edge)
        return nid

    def add_technology(self, name: str, version: str = "", asset: Optional[str] = None,
                       properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        props["version"] = version
        label = f"{name} {version}".strip()
        node = GraphNode(node_type=NodeType.TECHNOLOGY, label=label, value=name, properties=props)
        nid = self.graph.add_node(node)
        if asset:
            asset_node = self.graph.get_node_by_value(asset)
            if asset_node:
                edge = GraphEdge(source_id=asset_node.node_id, target_id=nid,
                                 edge_type=EdgeType.USES_TECHNOLOGY, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_endpoint(self, url: str, asset: Optional[str] = None,
                     properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        node = GraphNode(node_type=NodeType.ENDPOINT, label=url, value=url, properties=props)
        nid = self.graph.add_node(node)
        if asset:
            asset_node = self.graph.get_node_by_value(asset)
            if asset_node:
                edge = GraphEdge(source_id=asset_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_ENDPOINT, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_finding(self, title: str, severity: str = "medium", risk_score: float = 0.0,
                    asset: Optional[str] = None, technology: Optional[str] = None,
                    properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        props["severity"] = severity
        props["risk_score"] = risk_score
        severity_weights = {"critical": 40, "high": 30, "medium": 20, "low": 10, "info": 5}
        props["severity_weight"] = severity_weights.get(severity, 10)
        node = GraphNode(node_type=NodeType.FINDING, label=title, value=title,
                         properties=props, risk_score=risk_score)
        nid = self.graph.add_node(node)
        if asset:
            asset_node = self.graph.get_node_by_value(asset)
            if asset_node:
                edge = GraphEdge(source_id=asset_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_FINDING, confidence=1.0)
                self.graph.add_edge(edge)
        if technology:
            tech_node = self.graph.get_node_by_value(technology)
            if tech_node:
                edge = GraphEdge(source_id=tech_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_FINDING, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_organization(self, name: str, properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        node = GraphNode(node_type=NodeType.ORGANIZATION, label=name, value=name, properties=props)
        return self.graph.add_node(node)

    def add_certificate(self, subject: str, issuer: str = "", asset: Optional[str] = None,
                        properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        props["issuer"] = issuer
        node = GraphNode(node_type=NodeType.CERTIFICATE, label=subject, value=subject, properties=props)
        nid = self.graph.add_node(node)
        if asset:
            asset_node = self.graph.get_node_by_value(asset)
            if asset_node:
                edge = GraphEdge(source_id=asset_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_CERTIFICATE, confidence=1.0)
                self.graph.add_edge(edge)
        return nid

    def add_url(self, url: str, asset: Optional[str] = None,
                properties: Optional[Dict[str, Any]] = None) -> str:
        props = properties or {}
        node = GraphNode(node_type=NodeType.URL, label=url, value=url, properties=props)
        nid = self.graph.add_node(node)
        if asset:
            asset_node = self.graph.get_node_by_value(asset)
            if asset_node:
                edge = GraphEdge(source_id=asset_node.node_id, target_id=nid,
                                 edge_type=EdgeType.HAS_ENDPOINT, confidence=1.0)
                self.graph.add_edge(edge)
        return nid


# ---------------------------------------------------------------------------
# Graph query engine
# ---------------------------------------------------------------------------

class GraphQueryEngine:
    """Query the attack surface graph."""

    def __init__(self, graph: AttackSurfaceGraph):
        self.graph = graph

    def find_assets_using_technology(self, tech_name: str) -> List[GraphNode]:
        """Find all assets using a given technology."""
        tech_nodes = [n for n in self.graph.list_nodes(NodeType.TECHNOLOGY)
                      if tech_name.lower() in n.value.lower()]
        assets = set()
        for tn in tech_nodes:
            # find assets connected to this technology
            neighbors = self.graph.get_neighbors(tn.node_id, direction="in")
            for n in neighbors:
                if n.node_type in (NodeType.DOMAIN, NodeType.SUBDOMAIN, NodeType.IP_ADDRESS):
                    assets.add(n.node_id)
        return [self.graph.get_node(nid) for nid in assets if self.graph.get_node(nid)]

    def find_critical_findings_for_production(self) -> List[GraphNode]:
        """Find critical findings affecting production assets."""
        findings = self.graph.list_nodes(NodeType.FINDING)
        result = []
        for f in findings:
            if f.properties.get("severity") != "critical":
                continue
            # check if connected to production asset
            neighbors = self.graph.get_neighbors(f.node_id, direction="in")
            for n in neighbors:
                if n.properties.get("production", False) or n.properties.get("business_critical", False):
                    result.append(f)
                    break
        return result

    def find_connected_to_ip(self, ip: str) -> Dict[str, List[GraphNode]]:
        """Find everything connected to an IP address."""
        ip_node = self.graph.get_node_by_value(ip, NodeType.IP_ADDRESS)
        if not ip_node:
            return {}
        result = {"ip": [ip_node]}
        # services
        services = self.graph.get_neighbors(ip_node.node_id, edge_type=EdgeType.RUNS_SERVICE, direction="out")
        result["services"] = services
        # from services, get technologies
        techs = set()
        for s in services:
            t = self.graph.get_neighbors(s.node_id, edge_type=EdgeType.USES_TECHNOLOGY, direction="out")
            techs.update(t.node_id for t in t)
        result["technologies"] = [self.graph.get_node(nid) for nid in techs if self.graph.get_node(nid)]
        # findings
        findings = set()
        for nid in [ip_node.node_id] + [s.node_id for s in services]:
            f = self.graph.get_neighbors(nid, edge_type=EdgeType.HAS_FINDING, direction="out")
            findings.update(f.node_id for f in f)
        result["findings"] = [self.graph.get_node(nid) for nid in findings if self.graph.get_node(nid)]
        # endpoints
        endpoints = set()
        for nid in [ip_node.node_id] + [s.node_id for s in services]:
            e = self.graph.get_neighbors(nid, edge_type=EdgeType.HAS_ENDPOINT, direction="out")
            endpoints.update(e.node_id for e in e)
        result["endpoints"] = [self.graph.get_node(nid) for nid in endpoints if self.graph.get_node(nid)]
        return result

    def find_all_paths_between(self, source_value: str, target_value: str) -> List[List[str]]:
        """Find all simple paths between two nodes (by value)."""
        source_nodes = self.graph.query_by_value(source_value)
        target_nodes = self.graph.query_by_value(target_value)
        all_paths = []
        for sn in source_nodes:
            for tn in target_nodes:
                path = self.graph.find_path(sn.node_id, tn.node_id)
                if path:
                    all_paths.append(path)
        return all_paths

    def get_asset_context(self, asset_value: str) -> Dict[str, Any]:
        """Get full context for an asset."""
        node = self.graph.get_node_by_value(asset_value)
        if not node:
            return {}
        neighbors = self.graph.get_neighbors(node.node_id, direction="both")
        edges = self.graph.get_edges_for_node(node.node_id, direction="both")
        # group neighbors by type
        by_type = defaultdict(list)
        for n in neighbors:
            by_type[n.node_type.value].append(n.to_dict())
        return {
            "node": node.to_dict(),
            "importance": node.importance_score,
            "risk": node.risk_score,
            "connections": {k: v for k, v in by_type.items()},
            "edge_count": len(edges),
            "edge_types": list(set(e.edge_type.value for e in edges)),
        }

    def search(self, query: str) -> List[GraphNode]:
        """Search nodes by label or value."""
        return self.graph.query_by_value(query)

    def get_top_risk_nodes(self, limit: int = 10) -> List[GraphNode]:
        """Get nodes with highest risk scores."""
        nodes = self.graph.list_nodes()
        nodes.sort(key=lambda n: n.risk_score, reverse=True)
        return nodes[:limit]

    def get_top_important_nodes(self, limit: int = 10) -> List[GraphNode]:
        """Get nodes with highest importance scores."""
        nodes = self.graph.list_nodes()
        nodes.sort(key=lambda n: n.importance_score, reverse=True)
        return nodes[:limit]


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_attack_surface_graph() -> AttackSurfaceGraph:
    return AttackSurfaceGraph()


def create_relationship_builder(graph: AttackSurfaceGraph) -> RelationshipBuilder:
    return RelationshipBuilder(graph)


def create_graph_query_engine(graph: AttackSurfaceGraph) -> GraphQueryEngine:
    return GraphQueryEngine(graph)


__all__ = [
    "NodeType", "EdgeType", "NodeImportance",
    "GraphNode", "GraphEdge", "AttackPath", "GraphSnapshot", "GraphDiff",
    "AttackSurfaceGraph", "RelationshipBuilder", "GraphQueryEngine",
    "create_attack_surface_graph", "create_relationship_builder", "create_graph_query_engine",
]
