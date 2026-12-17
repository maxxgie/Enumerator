"""Attack Path Exporter — Export attack paths to various formats."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from .graph import AttackPathGraph


@dataclass
class AttackPathExporter:
    """Export attack paths to multiple formats."""
    
    paths: list[dict] = field(default_factory=list)
    graph: AttackPathGraph | None = None
    
    def __post_init__(self):
        if self.graph is None:
            self.graph = AttackPathGraph()
        if self.paths is None:
            self.paths = []
    
    def add_path(self, path: dict) -> None:
        """Add a path to the exporter."""
        self.paths.append(path)
        # Also add to graph
        graph = cast(AttackPathGraph, self.graph)
        for node in path.get("nodes", []):
            node_id = node.get("id")
            if node_id:
                attrs = {k: v for k, v in node.items() if k != "id"}
                graph.add_node(node_id, **attrs)
        for edge in path.get("edges", []):
            src = edge.get("from") or edge.get("source")
            dst = edge.get("to") or edge.get("target")
            if src and dst:
                attrs = {k: v for k, v in edge.items() 
                        if k not in ("from", "to", "source", "target")}
                graph.add_edge(src, dst, **attrs)
    
    def add_paths(self, paths: list[dict]) -> None:
        """Add multiple paths."""
        for path in paths:
            self.add_path(path)
    
    def to_json(self, path: str | Path | None = None, indent: int = 2) -> str:
        """Export to JSON format."""
        data = {
            "attack_paths": self.paths,
            "graph": cast(AttackPathGraph, self.graph).to_dict(),
            "summary": self._generate_summary(),
        }
        json_str = json.dumps(data, indent=indent, default=str)
        if path:
            Path(path).write_text(json_str, encoding="utf-8")
        return json_str
    
    def to_graphml(self, path: str | Path | None = None) -> str:
        """Export to GraphML format."""
        # Build combined graph from all paths
        combined = AttackPathGraph()
        for p in self.paths:
            for node in p.get("nodes", []):
                node_id = node.get("id")
                if node_id:
                    attrs = {k: v for k, v in node.items() if k != "id"}
                    combined.add_node(node_id, **attrs)
            for edge in p.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                if src and dst:
                    attrs = {k: v for k, v in edge.items() 
                            if k not in ("from", "to", "source", "target")}
                    combined.add_edge(src, dst, **attrs)
        
        graphml = combined.to_graphml()
        if path:
            Path(path).write_text(graphml, encoding="utf-8")
        return graphml
    
    def to_dot(self, path: str | Path | None = None) -> str:
        """Export to DOT (Graphviz) format."""
        combined = AttackPathGraph()
        for p in self.paths:
            for node in p.get("nodes", []):
                node_id = node.get("id")
                if node_id:
                    attrs = {k: v for k, v in node.items() if k != "id"}
                    combined.add_node(node_id, **attrs)
            for edge in p.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                if src and dst:
                    attrs = {k: v for k, v in edge.items() 
                            if k not in ("from", "to", "source", "target")}
                    combined.add_edge(src, dst, **attrs)
        
        dot = combined.to_dot()
        if path:
            Path(path).write_text(dot, encoding="utf-8")
        return dot
    
    def to_cytoscape(self, path: str | Path | None = None) -> str:
        """Export to Cytoscape.js JSON format."""
        elements = []
        
        # Add nodes
        node_ids = set()
        for p in self.paths:
            for node in p.get("nodes", []):
                node_id = node.get("id")
                if node_id and node_id not in node_ids:
                    node_ids.add(node_id)
                    elements.append({
                        "data": {
                            "id": node_id,
                            **{k: v for k, v in node.items() if k != "id"}
                        }
                    })
        
        # Add edges
        for p in self.paths:
            for edge in p.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                if src and dst:
                    elements.append({
                        "data": {
                            "source": src,
                            "target": dst,
                            **{k: v for k, v in edge.items() 
                              if k not in ("from", "to", "source", "target")}
                        }
                    })
        
        data = {"elements": elements}
        json_str = json.dumps(data, indent=2, default=str)
        if path:
            Path(path).write_text(json_str, encoding="utf-8")
        return json_str
    
    def to_mermaid(self, path: str | Path | None = None) -> str:
        """Export to Mermaid diagram format."""
        lines = ["graph TD"]
        node_ids = set()
        
        for p in self.paths:
            for node in p.get("nodes", []):
                node_id = node.get("id")
                if node_id and node_id not in node_ids:
                    node_ids.add(node_id)
                    label = node.get("label", node_id)
                    node_type = node.get("node_type", "asset")
                    # Style by node type
                    if node_type == "crown_jewel":
                        lines.append(f'    {node_id}["{label}"]:::crown')
                    elif node_type == "credential":
                        lines.append(f'    {node_id}["{label}"]:::cred')
                    elif node_type == "finding":
                        severity = node.get("severity", "info")
                        lines.append(f'    {node_id}["{label}"]:::finding_{severity}')
                    else:
                        lines.append(f'    {node_id}["{label}"]')
            
            for edge in p.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                relation = edge.get("relation", "")
                if src and dst:
                    lines.append(f'    {src} -- "{relation}" --> {dst}')
        
        # Add styling
        lines.extend([
            "",
            "    classDef crown fill:#ff0000,color:#fff,stroke:#333,stroke-width:3px;",
            "    classDef cred fill:#ff8800,color:#fff,stroke:#333,stroke-width:2px;",
            "    classDef finding_critical fill:#cc0000,color:#fff,stroke:#333;",
            "    classDef finding_high fill:#ff4444,color:#fff,stroke:#333;",
            "    classDef finding_medium fill:#ffaa00,color:#333,stroke:#333;",
            "    classDef finding_low fill:#ffff00,color:#333,stroke:#333;",
            "    classDef finding_info fill:#8888ff,color:#fff,stroke:#333;",
        ])
        
        mermaid = "\n".join(lines)
        if path:
            Path(path).write_text(mermaid, encoding="utf-8")
        return mermaid
    
    def to_markdown(self, path: str | Path | None = None) -> str:
        """Export to Markdown report format."""
        lines = [
            "# Attack Path Analysis Report",
            "",
            f"**Total Paths:** {len(self.paths)}",
            f"**Generated:** {self._timestamp()}",
            "",
            "## Summary",
            "",
        ]
        
        summary = self._generate_summary()
        lines.extend([
            f"- **Unique Nodes:** {summary['unique_nodes']}",
            f"- **Unique Edges:** {summary['unique_edges']}",
            f"- **Node Types:** {', '.join(f'{k}: {v}' for k, v in summary['node_types'].items())}",
            f"- **Relation Types:** {', '.join(f'{k}: {v}' for k, v in summary['relation_types'].items())}",
            f"- **Max Path Score:** {summary['max_score']:.2f}",
            f"- **Avg Path Score:** {summary['avg_score']:.2f}",
            "",
            "## Paths",
            "",
        ])
        
        for i, apath in enumerate(self.paths, 1):
            score = apath.get("score", 0)
            length = apath.get("length", len(apath.get("nodes", [])))
            lines.extend([
                f"### Path {i} (Score: {score:.2f}, Length: {length})",
                "",
                "#### Nodes",
                "",
            ])

            for node in apath.get("nodes", []):
                node_type = node.get("node_type", "unknown")
                label = node.get("label", node.get("id", "unknown"))
                severity = node.get("severity", "info")
                lines.append(f"- **{label}** ({node_type}, {severity})")
            
            lines.extend(["", "#### Edges", ""])
            
            for edge in apath.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                relation = edge.get("relation", "chains_into")
                lines.append(f"- {src} --{relation}--> {dst}")
            
            lines.append("")
        
        markdown = "\n".join(lines)
        if path:
            Path(path).write_text(markdown, encoding="utf-8")
        return markdown
    
    def _generate_summary(self) -> dict:
        """Generate summary statistics."""
        node_ids = set()
        edge_keys = set()
        node_types: dict[str, int] = {}
        relation_types: dict[str, int] = {}
        scores = []
        
        for p in self.paths:
            score = p.get("score", 0)
            if score:
                scores.append(score)
            
            for node in p.get("nodes", []):
                node_ids.add(node.get("id"))
                ntype = node.get("node_type", "unknown")
                node_types[ntype] = node_types.get(ntype, 0) + 1
            
            for edge in p.get("edges", []):
                src = edge.get("from") or edge.get("source")
                dst = edge.get("to") or edge.get("target")
                relation = edge.get("relation", "unknown")
                edge_keys.add((src, dst, relation))
                relation_types[relation] = relation_types.get(relation, 0) + 1
        
        return {
            "unique_nodes": len(node_ids),
            "unique_edges": len(edge_keys),
            "node_types": node_types,
            "relation_types": relation_types,
            "max_score": max(scores) if scores else 0,
            "avg_score": sum(scores) / len(scores) if scores else 0,
        }
    
    def _timestamp(self) -> str:
        from datetime import UTC, datetime
        return datetime.now(UTC).isoformat()
    
    def export_all(self, output_dir: str | Path, prefix: str = "attack_paths") -> dict[str, str]:
        """Export to all formats in a directory."""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        files = {}
        formats = [
            ("json", self.to_json, ".json"),
            ("graphml", self.to_graphml, ".graphml"),
            ("dot", self.to_dot, ".dot"),
            ("cytoscape", self.to_cytoscape, ".json"),
            ("mermaid", self.to_mermaid, ".mmd"),
            ("markdown", self.to_markdown, ".md"),
        ]
        
        for name, method, ext in formats:
            filepath = output_dir / f"{prefix}{ext}"
            method(filepath)
            files[name] = str(filepath)
        
        return files


__all__ = ["AttackPathExporter"]