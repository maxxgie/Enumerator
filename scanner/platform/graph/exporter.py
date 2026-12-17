"""Asset graph exporter - exports graph to various formats."""

from __future__ import annotations

import json
from typing import Any

from .graph import AssetRelationshipGraph, NodeType


class AssetGraphExporter:
    """Exports asset relationship graph to various formats."""

    def __init__(self, graph: AssetRelationshipGraph):
        self.graph = graph

    def to_json(self, pretty: bool = True) -> str:
        """Export as JSON."""
        data = self.graph.to_dict()
        if pretty:
            return json.dumps(data, indent=2)
        return json.dumps(data)

    def to_graphml(self) -> str:
        """Export as GraphML (for yEd, Gephi, etc.)."""
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"',
            '         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"',
            '         xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns',
            '         http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">',
            '  <key id="label" for="node" attr.name="label" attr.type="string"/>',
            '  <key id="type" for="node" attr.name="type" attr.type="string"/>',
            '  <key id="criticality" for="node" attr.name="criticality" attr.type="int"/>',
            '  <key id="data" for="node" attr.name="data" attr.type="string"/>',
            '  <key id="edge_type" for="edge" attr.name="edge_type" attr.type="string"/>',
            '  <key id="weight" for="edge" attr.name="weight" attr.type="double"/>',
            '  <key id="label_e" for="edge" attr.name="label" attr.type="string"/>',
            '  <graph id="G" edgedefault="directed">',
        ]

        # Nodes
        for node in self.graph.nodes.values():
            data_str = json.dumps(node.data).replace('"', '&quot;')
            lines.append(
                f'    <node id="{node.id}">'
                f'<data key="label">{self._escape_xml(node.label)}</data>'
                f'<data key="type">{node.node_type.value}</data>'
                f'<data key="criticality">{node.criticality}</data>'
                f'<data key="data">{data_str}</data>'
                f'</node>'
            )

        # Edges
        for edge in self.graph.edges.values():
            lines.append(
                f'    <edge id="{edge.id}" source="{edge.source_id}" target="{edge.target_id}">'
                f'<data key="edge_type">{edge.edge_type.value}</data>'
                f'<data key="weight">{edge.weight}</data>'
                f'<data key="label_e">{self._escape_xml(edge.label)}</data>'
                f'</edge>'
            )

        lines.append('  </graph>')
        lines.append('</graphml>')
        return "\n".join(lines)

    def to_dot(self) -> str:
        """Export as DOT (GraphViz)."""
        lines = [
            'digraph AssetGraph {',
            '  rankdir=LR;',
            '  node [shape=box, style=filled];',
            '  edge [fontsize=10];',
        ]

        # Node style by type
        node_styles = {
            NodeType.ASSET: 'fillcolor=lightblue, shape=ellipse',
            NodeType.TECHNOLOGY: 'fillcolor=lightgreen, shape=box',
            NodeType.FINDING: 'fillcolor=lightcoral, shape=diamond',
            NodeType.CREDENTIAL: 'fillcolor=gold, shape=triangle',
            NodeType.ENDPOINT: 'fillcolor=plum, shape=parallelogram',
            NodeType.CROWN_JEWEL: 'fillcolor=red, fontcolor=white, shape=star',
            NodeType.NETWORK: 'fillcolor=lightgray, shape=folder',
            NodeType.CERTIFICATE: 'fillcolor=lightyellow, shape=note',
            NodeType.EMAIL: 'fillcolor=lightpink, shape=mail',
            NodeType.PERSON: 'fillcolor=lightcyan, shape=person',
        }

        # Nodes
        for node in self.graph.nodes.values():
            style = node_styles.get(node.node_type, 'fillcolor=white')
            label = self._escape_dot(node.label)
            lines.append(f'  "{node.id}" [label="{label}", {style}];')

        # Edges
        for edge in self.graph.edges.values():
            label = self._escape_dot(edge.label) if edge.label else ""
            lines.append(
                f'  "{edge.source_id}" -> "{edge.target_id}" '
                f'[label="{label}", penwidth={edge.weight * 1.5}];'
            )

        lines.append('}')
        return "\n".join(lines)

    def to_cytoscape(self) -> dict[str, Any]:
        """Export as Cytoscape.js JSON."""
        elements = []

        for node in self.graph.nodes.values():
            elements.append({
                "data": {
                    "id": node.id,
                    "label": node.label,
                    "type": node.node_type.value,
                    "criticality": node.criticality,
                    **node.data,
                },
                "classes": node.node_type.value,
            })

        for edge in self.graph.edges.values():
            elements.append({
                "data": {
                    "id": edge.id,
                    "source": edge.source_id,
                    "target": edge.target_id,
                    "type": edge.edge_type.value,
                    "weight": edge.weight,
                    "label": edge.label,
                    **edge.data,
                },
            })

        return {"elements": elements}

    def to_mermaid(self) -> str:
        """Export as Mermaid diagram."""
        lines = ["graph TD"]

        # Node definitions with styling
        for node in self.graph.nodes.values():
            node_id = node.id.replace(":", "_").replace(".", "_").replace("-", "_")
            label = node.label.replace('"', "'")
            style_class = node.node_type.value
            lines.append(f'  {node_id}["{label}"]:::{style_class}')

        # Edges
        for edge in self.graph.edges.values():
            src_id = edge.source_id.replace(":", "_").replace(".", "_").replace("-", "_")
            tgt_id = edge.target_id.replace(":", "_").replace(".", "_").replace("-", "_")
            label = edge.label.replace('"', "'") if edge.label else ""
            if label:
                lines.append(f'  {src_id} -->|{label}| {tgt_id}')
            else:
                lines.append(f'  {src_id} --> {tgt_id}')

        # Class definitions
        lines.append("")
        lines.append("  classDef asset fill:#add8e6,stroke:#333;")
        lines.append("  classDef technology fill:#90ee90,stroke:#333;")
        lines.append("  classDef finding fill:#f08080,stroke:#333;")
        lines.append("  classDef credential fill:#ffd700,stroke:#333;")
        lines.append("  classDef endpoint fill:#dda0dd,stroke:#333;")
        lines.append("  classDef crown_jewel fill:#ff0000,stroke:#333,color:#fff;")
        lines.append("  classDef network fill:#d3d3d3,stroke:#333;")
        lines.append("  classDef certificate fill:#ffffe0,stroke:#333;")

        return "\n".join(lines)

    def to_markdown(self) -> str:
        """Export as Markdown summary."""
        lines = [
            "# Asset Relationship Graph",
            "",
            f"**Nodes:** {self.graph.node_count} | **Edges:** {self.graph.edge_count}",
            "",
            "## Nodes by Type",
            "",
        ]

        nodes_by_type: dict[str, list] = {}
        for node in self.graph.nodes.values():
            nodes_by_type.setdefault(node.node_type.value, []).append(node)

        for ntype, nodes in sorted(nodes_by_type.items()):
            lines.append(f"### {ntype.title()} ({len(nodes)})")
            lines.append("")
            for node in nodes[:20]:  # Limit to 20 per type
                lines.append(f"- **{node.label}** (ID: `{node.id}`, Criticality: {node.criticality})")
            if len(nodes) > 20:
                lines.append(f"- ... and {len(nodes) - 20} more")
            lines.append("")

        lines.append("## Edges by Type")
        lines.append("")

        edges_by_type: dict[str, list] = {}
        for edge in self.graph.edges.values():
            edges_by_type.setdefault(edge.edge_type.value, []).append(edge)

        for etype, edges in sorted(edges_by_type.items()):
            lines.append(f"### {etype.replace('_', ' ').title()} ({len(edges)})")
            lines.append("")
            for edge in edges[:10]:
                src = self.graph.nodes.get(edge.source_id)
                tgt = self.graph.nodes.get(edge.target_id)
                src_label = src.label if src else edge.source_id
                tgt_label = tgt.label if tgt else edge.target_id
                lines.append(f"- `{src_label}` → `{tgt_label}` ({edge.label})")
            if len(edges) > 10:
                lines.append(f"- ... and {len(edges) - 10} more")
            lines.append("")

        return "\n".join(lines)

    def _escape_xml(self, text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")

    def _escape_dot(self, text: str) -> str:
        return text.replace('"', '\\"').replace("\n", "\\n").replace("\r", "")