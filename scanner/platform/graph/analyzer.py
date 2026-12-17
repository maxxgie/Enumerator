"""Asset graph analyzer - analyzes the relationship graph for insights."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .graph import AssetRelationshipGraph, GraphNode, NodeType


@dataclass
class GraphMetrics:
    """Metrics computed from the asset graph."""

    node_count: int
    edge_count: int
    nodes_by_type: dict[str, int]
    edges_by_type: dict[str, int]
    avg_degree: float
    max_degree: int
    connected_components: int
    crown_jewel_count: int
    critical_finding_count: int
    credential_count: int
    technology_count: int


@dataclass
class AttackPath:
    """Represents an attack path in the graph."""

    path: list[GraphNode]
    edges: list[Any]
    score: float
    length: int
    source_type: str
    target_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": [n.to_dict() for n in self.path],
            "score": self.score,
            "length": self.length,
            "source_type": self.source_type,
            "target_type": self.target_type,
        }


class AssetGraphAnalyzer:
    """Analyzes asset relationship graph for security insights."""

    def __init__(self, graph: AssetRelationshipGraph):
        self.graph = graph

    def compute_metrics(self) -> GraphMetrics:
        """Compute basic graph metrics."""
        nodes_by_type: defaultdict[str, int] = defaultdict(int)
        for node in self.graph.nodes.values():
            nodes_by_type[node.node_type.value] += 1

        edges_by_type: defaultdict[str, int] = defaultdict(int)
        for edge in self.graph.edges.values():
            edges_by_type[edge.edge_type.value] += 1

        degrees = [len(self.graph.adjacency.get(nid, set())) for nid in self.graph.nodes]

        return GraphMetrics(
            node_count=self.graph.node_count,
            edge_count=self.graph.edge_count,
            nodes_by_type=dict(nodes_by_type),
            edges_by_type=dict(edges_by_type),
            avg_degree=sum(degrees) / len(degrees) if degrees else 0,
            max_degree=max(degrees) if degrees else 0,
            connected_components=self._count_connected_components(),
            crown_jewel_count=nodes_by_type.get(NodeType.CROWN_JEWEL.value, 0),
            critical_finding_count=sum(
                1 for n in self.graph.nodes.values()
                if n.node_type == NodeType.FINDING and n.criticality >= 4
            ),
            credential_count=nodes_by_type.get(NodeType.CREDENTIAL.value, 0),
            technology_count=nodes_by_type.get(NodeType.TECHNOLOGY.value, 0),
        )

    def _count_connected_components(self) -> int:
        """Count weakly connected components."""
        visited = set()
        components = 0

        def dfs(node_id: str):
            stack = [node_id]
            while stack:
                current = stack.pop()
                if current in visited:
                    continue
                visited.add(current)
                # Traverse both directions (weak connectivity)
                for neighbor in self.graph.adjacency.get(current, set()):
                    if neighbor not in visited:
                        stack.append(neighbor)
                for neighbor in self.graph.reverse_adjacency.get(current, set()):
                    if neighbor not in visited:
                        stack.append(neighbor)

        for node_id in self.graph.nodes:
            if node_id not in visited:
                dfs(node_id)
                components += 1

        return components

    def find_attack_paths(
        self,
        source_types: list[NodeType] | None = None,
        target_types: list[NodeType] | None = None,
        max_length: int = 5,
        min_score: float = 10.0,
    ) -> list[AttackPath]:
        """Find attack paths from sources to targets."""
        if source_types is None:
            source_types = [NodeType.FINDING, NodeType.CREDENTIAL, NodeType.ENDPOINT]
        if target_types is None:
            target_types = [NodeType.CROWN_JEWEL, NodeType.ASSET]

        source_nodes = [n for n in self.graph.nodes.values() if n.node_type in source_types]
        target_nodes = [n for n in self.graph.nodes.values() if n.node_type in target_types]

        paths = []
        for source in source_nodes:
            for target in target_nodes:
                if source.id == target.id:
                    continue
                found_paths = self.graph.find_paths(source.id, target.id, max_depth=max_length)
                for path_ids in found_paths:
                    path_nodes = [self.graph.nodes[nid] for nid in path_ids]
                    path_edges = []
                    for i in range(len(path_ids) - 1):
                        edges = self.graph.get_edges_between(path_ids[i], path_ids[i + 1])
                        path_edges.extend(edges)

                    score = self._calculate_path_score(path_nodes, path_edges)
                    if score >= min_score:
                        paths.append(AttackPath(
                            path=path_nodes,
                            edges=path_edges,
                            score=score,
                            length=len(path_nodes) - 1,
                            source_type=source.node_type.value,
                            target_type=target.node_type.value,
                        ))

        # Sort by score descending
        paths.sort(key=lambda p: p.score, reverse=True)
        return paths

    def _calculate_path_score(self, nodes: list[GraphNode], edges: list[Any]) -> float:
        """Calculate attack path score."""
        score = 0.0

        # Node criticality scores
        for node in nodes:
            score += node.criticality * 10

        # Edge weight scores
        for edge in edges:
            score += edge.weight * 5

        # Bonus for crown jewel targets
        if any(n.node_type == NodeType.CROWN_JEWEL for n in nodes):
            score += 50

        # Bonus for credential involvement
        if any(n.node_type == NodeType.CREDENTIAL for n in nodes):
            score += 20

        # Bonus for finding chain
        finding_count = sum(1 for n in nodes if n.node_type == NodeType.FINDING)
        if finding_count >= 2:
            score += finding_count * 5

        return score

    def find_exposed_crown_jewels(self) -> list[GraphNode]:
        """Find crown jewels directly exposed to findings."""
        crown_jewels = [n for n in self.graph.nodes.values() if n.node_type == NodeType.CROWN_JEWEL]
        exposed = []

        for cj in crown_jewels:
            # Check if any finding directly affects this crown jewel
            for edge in self.graph.edges.values():
                if edge.target_id == cj.id and edge.source_id in self.graph.nodes:
                    source = self.graph.nodes[edge.source_id]
                    if source.node_type == NodeType.FINDING and source.criticality >= 3:
                        exposed.append(cj)
                        break

        return exposed

    def find_credential_reuse(self) -> list[tuple[GraphNode, GraphNode]]:
        """Find credentials reused across assets."""
        creds = [n for n in self.graph.nodes.values() if n.node_type == NodeType.CREDENTIAL]
        reuse_pairs = []

        for i, cred1 in enumerate(creds):
            for cred2 in creds[i + 1:]:
                # Check if same username/password
                if (cred1.data.get("username") == cred2.data.get("username") and
                    cred1.data.get("type") == cred2.data.get("type")):
                    reuse_pairs.append((cred1, cred2))

        return reuse_pairs

    def find_technology_clusters(self) -> dict[str, list[GraphNode]]:
        """Find assets grouped by technology."""
        tech_to_assets = defaultdict(list)

        for node in self.graph.nodes.values():
            if node.node_type == NodeType.ASSET:
                # Would need technology edges to properly cluster
                # For now, use data hints
                tech_hint = node.data.get("technology", "unknown")
                tech_to_assets[tech_hint].append(node)

        return dict(tech_to_assets)

    def get_high_risk_assets(self, threshold: int = 4) -> list[GraphNode]:
        """Get assets with high criticality."""
        return [
            n for n in self.graph.nodes.values()
            if n.node_type == NodeType.ASSET and n.criticality >= threshold
        ]

    def export_summary(self) -> dict[str, Any]:
        """Export analysis summary."""
        metrics = self.compute_metrics()
        attack_paths = self.find_attack_paths()
        exposed_jewels = self.find_exposed_crown_jewels()
        cred_reuse = self.find_credential_reuse()
        high_risk = self.get_high_risk_assets()

        return {
            "metrics": {
                "nodes": metrics.node_count,
                "edges": metrics.edge_count,
                "nodes_by_type": metrics.nodes_by_type,
                "edges_by_type": metrics.edges_by_type,
                "avg_degree": metrics.avg_degree,
                "max_degree": metrics.max_degree,
                "connected_components": metrics.connected_components,
            },
            "crown_jewels": {
                "total": metrics.crown_jewel_count,
                "exposed": len(exposed_jewels),
            },
            "findings": {
                "critical": metrics.critical_finding_count,
            },
            "credentials": {
                "total": metrics.credential_count,
                "reuse_pairs": len(cred_reuse),
            },
            "attack_paths": {
                "total": len(attack_paths),
                "top_paths": [p.to_dict() for p in attack_paths[:10]],
            },
            "high_risk_assets": [n.to_dict() for n in high_risk[:10]],
        }