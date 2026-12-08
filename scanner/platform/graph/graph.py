"""Core graph data structures for asset relationships."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
import json


class NodeType(str, Enum):
    """Types of nodes in the asset relationship graph."""

    ASSET = "asset"                    # Domain, subdomain, IP
    TECHNOLOGY = "technology"          # CMS, framework, server
    FINDING = "finding"                # Vulnerability, misconfiguration
    CREDENTIAL = "credential"          # Discovered credentials
    ENDPOINT = "endpoint"              # API endpoint, URL path
    CROWN_JEWEL = "crown_jewel"        # High-value asset
    NETWORK = "network"                # ASN, CIDR, hosting provider
    CERTIFICATE = "certificate"        # SSL/TLS certificate
    EMAIL = "email"                    # Email address
    PERSON = "person"                  # Person/contact


class EdgeType(str, Enum):
    """Types of edges in the asset relationship graph."""

    # Asset relationships
    SUBDOMAIN_OF = "subdomain_of"              # sub.example.com -> example.com
    RESOLVES_TO = "resolves_to"                # domain -> IP
    HOSTED_ON = "hosted_on"                    # asset -> hosting provider/ASN
    SAME_CERTIFICATE = "same_certificate"      # assets sharing cert
    SAME_SERVER = "same_server"                # assets on same server

    # Technology relationships
    RUNS_ON = "runs_on"                        # asset -> technology
    POWERED_BY = "powered_by"                  # asset -> framework/CMS
    USES_LIBRARY = "uses_library"              # asset -> library

    # Finding relationships
    AFFECTS = "affects"                        # finding -> asset
    CHAINED_WITH = "chained_with"              # finding -> finding (attack chain)

    # Credential relationships
    VALID_FOR = "valid_for"                    # credential -> asset
    REUSES = "reuses"                          # credential -> credential (password reuse)

    # Endpoint relationships
    ENDPOINT_OF = "endpoint_of"                # endpoint -> asset
    CALLS = "calls"                            # endpoint -> endpoint (API calls)
    PARAMETER_OF = "parameter_of"              # parameter -> endpoint

    # Crown jewel relationships
    PROTECTS = "protects"                      # finding -> crown_jewel (vuln protects)
    LEADS_TO = "leads_to"                      # asset -> crown_jewel (path to jewel)

    # Network relationships
    PART_OF = "part_of"                        # IP -> CIDR, domain -> ASN
    PEERS_WITH = "peers_with"                  # ASN -> ASN

    # Certificate relationships
    ISSUED_BY = "issued_by"                    # cert -> CA
    SIGNED_BY = "signed_by"                    # cert -> cert (chain)

    # Email/Person relationships
    BELONGS_TO = "belongs_to"                  # email -> person
    WORKS_AT = "works_at"                      # person -> org
    CONTACT_FOR = "contact_for"                # person -> asset


@dataclass
class GraphNode:
    """Node in the asset relationship graph."""

    id: str
    node_type: NodeType
    label: str
    data: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    criticality: int = 0  # 0-5

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.node_type.value,
            "label": self.label,
            "data": self.data,
            "created_at": self.created_at,
            "criticality": self.criticality,
        }


@dataclass
class GraphEdge:
    """Edge in the asset relationship graph."""

    id: str
    source_id: str
    target_id: str
    edge_type: EdgeType
    label: str = ""
    weight: float = 1.0
    data: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "type": self.edge_type.value,
            "label": self.label,
            "weight": self.weight,
            "data": self.data,
            "created_at": self.created_at,
        }


class AssetRelationshipGraph:
    """Directed graph for asset relationships."""

    def __init__(self):
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}
        self.adjacency: dict[str, set[str]] = {}  # source -> set of targets
        self.reverse_adjacency: dict[str, set[str]] = {}  # target -> set of sources

    def add_node(self, node: GraphNode) -> GraphNode:
        """Add or update a node."""
        self.nodes[node.id] = node
        if node.id not in self.adjacency:
            self.adjacency[node.id] = set()
        if node.id not in self.reverse_adjacency:
            self.reverse_adjacency[node.id] = set()
        return node

    def add_edge(self, edge: GraphEdge) -> GraphEdge:
        """Add an edge between existing nodes."""
        if edge.source_id not in self.nodes or edge.target_id not in self.nodes:
            raise ValueError("Both source and target nodes must exist")
        self.edges[edge.id] = edge
        self.adjacency[edge.source_id].add(edge.target_id)
        self.reverse_adjacency[edge.target_id].add(edge.source_id)
        return edge

    def get_node(self, node_id: str) -> GraphNode | None:
        return self.nodes.get(node_id)

    def get_edge(self, edge_id: str) -> GraphEdge | None:
        return self.edges.get(edge_id)

    def get_neighbors(self, node_id: str, direction: str = "out") -> list[GraphNode]:
        """Get neighboring nodes."""
        if direction == "out":
            neighbor_ids = self.adjacency.get(node_id, set())
        elif direction == "in":
            neighbor_ids = self.reverse_adjacency.get(node_id, set())
        else:
            neighbor_ids = self.adjacency.get(node_id, set()) | self.reverse_adjacency.get(node_id, set())
        return [self.nodes[nid] for nid in neighbor_ids if nid in self.nodes]

    def get_edges_between(self, source_id: str, target_id: str) -> list[GraphEdge]:
        """Get all edges between two nodes."""
        result = []
        for edge in self.edges.values():
            if edge.source_id == source_id and edge.target_id == target_id:
                result.append(edge)
        return result

    def find_paths(self, start_id: str, end_id: str, max_depth: int = 5) -> list[list[str]]:
        """Find all paths between two nodes (DFS with depth limit)."""
        if start_id not in self.nodes or end_id not in self.nodes:
            return []

        paths = []
        visited = set()

        def dfs(current: str, path: list[str]):
            if len(path) > max_depth:
                return
            if current == end_id:
                paths.append(path.copy())
                return

            visited.add(current)
            for neighbor in self.adjacency.get(current, set()):
                if neighbor not in visited:
                    path.append(neighbor)
                    dfs(neighbor, path)
                    path.pop()
            visited.remove(current)

        dfs(start_id, [start_id])
        return paths

    def get_subgraph(self, node_ids: set[str]) -> AssetRelationshipGraph:
        """Extract a subgraph containing only the specified nodes."""
        subgraph = AssetRelationshipGraph()
        for nid in node_ids:
            if nid in self.nodes:
                subgraph.add_node(self.nodes[nid])
        for edge in self.edges.values():
            if edge.source_id in node_ids and edge.target_id in node_ids:
                subgraph.add_edge(edge)
        return subgraph

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges.values()],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)