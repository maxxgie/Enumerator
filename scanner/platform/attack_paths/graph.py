"""Attack Path Graph — NetworkX-based directed graph for attack path analysis."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

try:
    import networkx as nx
except ImportError:
    nx = None


@dataclass
class AttackPathGraph:
    """Directed graph representing attack paths."""
    
    graph: Any = field(default_factory=lambda: nx.DiGraph() if nx else None)
    
    def __post_init__(self):
        if self.graph is None and nx is not None:
            self.graph = nx.DiGraph()
        elif self.graph is None:
            self.graph = {}
    
    def add_node(self, node_id: str, **attributes) -> None:
        """Add a node to the graph."""
        if nx and isinstance(self.graph, nx.DiGraph):
            self.graph.add_node(node_id, **attributes)
        else:
            self.graph[node_id] = {"attributes": attributes, "edges_out": [], "edges_in": []}
    
    def add_edge(self, src: str, dst: str, **attributes) -> None:
        """Add an edge to the graph."""
        if nx and isinstance(self.graph, nx.DiGraph):
            self.graph.add_edge(src, dst, **attributes)
        else:
            if src not in self.graph:
                self.graph[src] = {"attributes": {}, "edges_out": [], "edges_in": []}
            if dst not in self.graph:
                self.graph[dst] = {"attributes": {}, "edges_out": [], "edges_in": []}
            self.graph[src]["edges_out"].append({"to": dst, "attributes": attributes})
            self.graph[dst]["edges_in"].append({"from": src, "attributes": attributes})
    
    def get_node(self, node_id: str) -> dict | None:
        """Get node attributes."""
        if nx and isinstance(self.graph, nx.DiGraph):
            if self.graph.has_node(node_id):
                return dict(self.graph.nodes[node_id])
            return None
        node = self.graph.get(node_id)
        return node["attributes"] if node else None
    
    def get_edges(self, node_id: str, direction: str = "out") -> list[dict]:
        """Get edges from or to a node."""
        if nx and isinstance(self.graph, nx.DiGraph):
            if direction == "out":
                return [{"to": dst, "attributes": attr} 
                        for _, dst, attr in self.graph.out_edges(node_id, data=True)]
            else:
                return [{"from": src, "attributes": attr} 
                        for src, _, attr in self.graph.in_edges(node_id, data=True)]
        node = self.graph.get(node_id)
        if not node:
            return []
        if direction == "out":
            return node["edges_out"]
        return node["edges_in"]
    
    def all_nodes(self) -> list[str]:
        """Get all node IDs."""
        if nx and isinstance(self.graph, nx.DiGraph):
            return list(self.graph.nodes())
        return list(self.graph.keys())
    
    def all_edges(self) -> list[tuple[str, str, dict]]:
        """Get all edges as (src, dst, attributes)."""
        if nx and isinstance(self.graph, nx.DiGraph):
            return [(u, v, attr) for u, v, attr in self.graph.edges(data=True)]
        edges = []
        for src, node in self.graph.items():
            for edge in node["edges_out"]:
                edges.append((src, edge["to"], edge["attributes"]))
        return edges
    
    def find_paths(self, source: str, target: str, max_depth: int = 6) -> list[list[str]]:
        """Find all simple paths from source to target up to max_depth."""
        if nx and isinstance(self.graph, nx.DiGraph):
            try:
                return list(nx.all_simple_paths(self.graph, source, target, cutoff=max_depth))
            except nx.NetworkXNoPath:
                return []
        # Fallback implementation without NetworkX
        paths = []
        
        def dfs(current: str, target: str, path: list[str], visited: set[str], depth: int) -> None:
            if depth > max_depth:
                return
            if current == target:
                paths.append(path[:])
                return
            for edge in self.get_edges(current, "out"):
                nxt = edge["to"]
                if nxt in visited:
                    continue
                visited.add(nxt)
                path.append(nxt)
                dfs(nxt, target, path, visited, depth + 1)
                path.pop()
                visited.remove(nxt)
        
        dfs(source, target, [source], {source}, 0)
        return paths
    
    def to_dict(self) -> dict:
        """Export graph to dictionary."""
        nodes = []
        edges = []
        for node_id in self.all_nodes():
            node_attrs = self.get_node(node_id) or {}
            nodes.append({"id": node_id, **node_attrs})
        for src, dst, attr in self.all_edges():
            edges.append({"source": src, "target": dst, **attr})
        return {"nodes": nodes, "edges": edges}
    
    def to_json(self) -> str:
        """Export graph to JSON string."""
        return json.dumps(self.to_dict(), indent=2)
    
    def to_graphml(self) -> str:
        """Export graph to GraphML format."""
        if nx and isinstance(self.graph, nx.DiGraph):
            import io
            f = io.BytesIO()
            nx.write_graphml(self.graph, f)
            return f.getvalue().decode("utf-8")
        # Simple GraphML fallback
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                 '  <graph id="attack_path" edgedefault="directed">']
        for node_id in self.all_nodes():
            self.get_node(node_id) or {}
            lines.append(f'    <node id="{node_id}"/>')
        for src, dst, _attr in self.all_edges():
            lines.append(f'    <edge source="{src}" target="{dst}"/>')
        lines.extend(['  </graph>', '</graphml>'])
        return "\n".join(lines)
    
    def to_dot(self) -> str:
        """Export graph to DOT format."""
        lines = ['digraph attack_path {', '  rankdir=LR;']
        for node_id in self.all_nodes():
            attrs = self.get_node(node_id) or {}
            label = attrs.get("label", node_id)
            color = attrs.get("color", "lightblue")
            lines.append(f'  "{node_id}" [label="{label}", style=filled, fillcolor="{color}"];')
        for src, dst, attr in self.all_edges():
            relation = attr.get("relation", "")
            lines.append(f'  "{src}" -> "{dst}" [label="{relation}"];')
        lines.append("}")
        return "\n".join(lines)


SEVERITY_WEIGHT = {
    "critical": 40,
    "high": 30,
    "medium": 20,
    "low": 10,
    "info": 5,
}

NODE_TYPE_WEIGHT = {
    "crown_jewel": 100,
    "credential": 50,
    "finding": 30,
    "asset": 20,
    "tech": 10,
}

RELATION_WEIGHT = {
    "exploits": 10,
    "chains_into": 8,
    "lateral_moves_to": 6,
    "accesses": 5,
    "discovers": 3,
}


def calculate_path_score(nodes: list[dict], edges: list[dict]) -> float:
    """Calculate criticality score for a path."""
    if not nodes:
        return 0.0
    
    node_score = sum(
        SEVERITY_WEIGHT.get(n.get("severity", "info"), 5) 
        + NODE_TYPE_WEIGHT.get(n.get("node_type", "asset"), 10)
        for n in nodes
    )
    
    edge_score = sum(
        RELATION_WEIGHT.get(e.get("relation", ""), 1)
        for e in edges
    )
    
    # Bonus for path length (longer chains = more complex attack)
    length_bonus = len(nodes) * 2
    
    return float(node_score + edge_score + length_bonus)


__all__ = [
    "NODE_TYPE_WEIGHT",
    "RELATION_WEIGHT",
    "SEVERITY_WEIGHT",
    "AttackPathGraph",
    "calculate_path_score",
]