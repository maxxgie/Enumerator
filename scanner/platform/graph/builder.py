"""Asset graph builder - builds relationship graph from database intelligence."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ...core.db import Database
from ..intel.intelligence import IntelStore
from .graph import AssetRelationshipGraph, EdgeType, GraphEdge, GraphNode, NodeType


@dataclass
class AssetGraphBuilder:
    """Builds asset relationship graph from database intelligence."""

    db: Database
    program_id: int
    store: IntelStore | None = None

    def __post_init__(self):
        if self.store is None:
            self.store = IntelStore.for_program(self.db, self.program_id)

    def build(self) -> AssetRelationshipGraph:
        """Build the complete asset relationship graph."""
        graph = AssetRelationshipGraph()

        # Add all node types
        self._add_asset_nodes(graph)
        self._add_technology_nodes(graph)
        self._add_finding_nodes(graph)
        self._add_credential_nodes(graph)
        self._add_endpoint_nodes(graph)
        self._add_crown_jewel_nodes(graph)
        self._add_network_nodes(graph)
        self._add_certificate_nodes(graph)
        self._add_email_nodes(graph)

        # Add all edges
        self._add_asset_edges(graph)
        self._add_technology_edges(graph)
        self._add_finding_edges(graph)
        self._add_credential_edges(graph)
        self._add_endpoint_edges(graph)
        self._add_crown_jewel_edges(graph)
        self._add_network_edges(graph)
        self._add_certificate_edges(graph)

        return graph

    def _add_asset_nodes(self, graph: AssetRelationshipGraph):
        """Add asset nodes (domains, subdomains, IPs)."""
        assert self.store is not None
        assets = self.store.db.list_targets(self.program_id, limit=1000)
        for asset in assets:
            value = asset.get("value", "")
            asset_type = asset.get("type", "domain")
            criticality = asset.get("criticality", 0)

            node = GraphNode(
                id=f"asset:{asset.get('id', hashlib.md5(value.encode()).hexdigest()[:8])}",
                node_type=NodeType.ASSET,
                label=value,
                data={
                    "type": asset_type,
                    "source": asset.get("source"),
                    "status": asset.get("status"),
                },
                criticality=criticality,
            )
            graph.add_node(node)

    def _add_technology_nodes(self, graph: AssetRelationshipGraph):
        """Add technology nodes (CMS, frameworks, servers)."""
        assert self.store is not None
        # From tech fingerprints
        fingerprints = self.store.db.list_tech_hits(self.program_id, limit=500)
        seen = set()
        for fp in fingerprints:
            tech_name = str(fp.get("technology") or fp.get("name") or "").lower()
            tech_version = fp.get("version", "")
            key = f"{tech_name}:{tech_version}"
            if key in seen:
                continue
            seen.add(key)

            node = GraphNode(
                id=f"tech:{hashlib.md5(key.encode()).hexdigest()[:8]}",
                node_type=NodeType.TECHNOLOGY,
                label=f"{tech_name} {tech_version}".strip(),
                data={
                    "name": tech_name,
                    "version": tech_version,
                    "category": fp.get("category"),
                    "confidence": fp.get("confidence"),
                },
                criticality=2 if (fp.get("confidence") or 0) > 0.7 else 1,
            )
            graph.add_node(node)

    def _add_finding_nodes(self, graph: AssetRelationshipGraph):
        """Add finding nodes (vulnerabilities, misconfigurations)."""
        assert self.store is not None
        findings = self.store.db.list_findings(limit=500, program_id=self.program_id)
        for finding in findings:
            node = GraphNode(
                id=f"finding:{finding.get('id', '')}",
                node_type=NodeType.FINDING,
                label=finding.get("title", "Unknown Finding"),
                data={
                    "severity": finding.get("severity"),
                    "confidence": finding.get("confidence"),
                    "type": finding.get("type"),
                    "module": finding.get("module"),
                    "url": finding.get("url"),
                    "cwe": finding.get("cwe"),
                },
                criticality=self._severity_to_criticality(finding.get("severity", "info")),
            )
            graph.add_node(node)

    def _add_credential_nodes(self, graph: AssetRelationshipGraph):
        """Add credential nodes."""
        assert self.store is not None
        fetch = getattr(self.store.db, "list_credentials", None)
        creds = fetch(self.program_id, limit=200) if fetch else []
        for cred in creds:
            node = GraphNode(
                id=f"cred:{cred.get('id', '')}",
                node_type=NodeType.CREDENTIAL,
                label=f"{cred.get('type', 'credential')}:{cred.get('username', 'unknown')}",
                data={
                    "type": cred.get("type"),
                    "username": cred.get("username"),
                    "source": cred.get("source"),
                    "valid": cred.get("valid"),
                },
                criticality=4 if cred.get("valid") else 2,
            )
            graph.add_node(node)

    def _add_endpoint_nodes(self, graph: AssetRelationshipGraph):
        """Add API endpoint nodes."""
        assert self.store is not None
        endpoints = self.store.db.list_api_endpoints(self.program_id, limit=500)
        for ep in endpoints:
            node = GraphNode(
                id=f"endpoint:{ep.get('id', '')}",
                node_type=NodeType.ENDPOINT,
                label=f"{ep.get('method', 'GET')} {ep.get('path', '/')}",
                data={
                    "method": ep.get("method"),
                    "path": ep.get("path"),
                    "spec_id": ep.get("spec_id"),
                    "params": ep.get("params"),
                },
                criticality=1,
            )
            graph.add_node(node)

    def _add_crown_jewel_nodes(self, graph: AssetRelationshipGraph):
        """Add crown jewel nodes (high-value assets)."""
        assert self.store is not None
        # Assets with high criticality
        assets = self.store.db.list_targets(self.program_id, limit=500)
        for asset in assets:
            if asset.get("criticality", 0) >= 4:
                node = GraphNode(
                    id=f"crown_jewel:{asset.get('id', '')}",
                    node_type=NodeType.CROWN_JEWEL,
                    label=f"Crown Jewel: {asset.get('value', '')}",
                    data={
                        "asset_id": asset.get("id"),
                        "asset_value": asset.get("value"),
                        "reason": "high_criticality",
                    },
                    criticality=5,
                )
                graph.add_node(node)

        # Add findings that affect crown jewels
        findings = self.store.db.list_findings(limit=500, program_id=self.program_id)
        for finding in findings:
            if finding.get("severity") in ("critical", "high"):
                node = GraphNode(
                    id=f"crown_jewel:finding_{finding.get('id', '')}",
                    node_type=NodeType.CROWN_JEWEL,
                    label=f"Critical Finding: {finding.get('title', '')}",
                    data={
                        "finding_id": finding.get("id"),
                        "reason": "critical_finding",
                    },
                    criticality=5,
                )
                graph.add_node(node)

    def _add_network_nodes(self, graph: AssetRelationshipGraph):
        """Add network nodes (ASN, CIDR)."""
        # This would be populated from network scanning results
        # For now, skip - would need network scan data

    def _add_certificate_nodes(self, graph: AssetRelationshipGraph):
        """Add certificate nodes."""
        # This would be populated from SSL/TLS scan results

    def _add_email_nodes(self, graph: AssetRelationshipGraph):
        """Add email nodes."""
        # This would be populated from email enumeration

    def _severity_to_criticality(self, severity: str) -> int:
        mapping = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
        return mapping.get(severity.lower(), 1)

    # Edge creation methods
    def _add_asset_edges(self, graph: AssetRelationshipGraph):
        """Add edges between assets."""
        assets = list(graph.nodes.values())
        asset_nodes = [n for n in assets if n.node_type == NodeType.ASSET]

        # Subdomain relationships
        for node in asset_nodes:
            label = node.label
            parts = label.split(".")
            if len(parts) > 2:  # Has subdomain
                # Find parent domain
                for i in range(1, len(parts) - 1):
                    parent = ".".join(parts[i:])
                    parent_id = f"asset:{hashlib.md5(parent.encode()).hexdigest()[:8]}"
                    if parent_id in graph.nodes:
                        edge = GraphEdge(
                            id=f"edge:{hashlib.md5(f'{node.id}->{parent_id}'.encode()).hexdigest()[:8]}",
                            source_id=node.id,
                            target_id=parent_id,
                            edge_type=EdgeType.SUBDOMAIN_OF,
                            label=f"subdomain of {parent}",
                        )
                        graph.add_edge(edge)
                        break

    def _add_technology_edges(self, graph: AssetRelationshipGraph):
        """Add edges from assets to technologies."""
        # This would require linking tech fingerprints to assets
        # Simplified: connect based on asset data

    def _add_finding_edges(self, graph: AssetRelationshipGraph):
        """Add edges from findings to affected assets."""
        for finding_id, finding_node in graph.nodes.items():
            if finding_node.node_type != NodeType.FINDING:
                continue
            asset_value = finding_node.data.get("url", "").split("/")[2] if finding_node.data.get("url") else ""
            if asset_value:
                asset_id = f"asset:{hashlib.md5(asset_value.encode()).hexdigest()[:8]}"
                if asset_id in graph.nodes:
                    edge = GraphEdge(
                        id=f"edge:{hashlib.md5(f'{finding_id}->{asset_id}'.encode()).hexdigest()[:8]}",
                        source_id=finding_id,
                        target_id=asset_id,
                        edge_type=EdgeType.AFFECTS,
                        label=f"affects {asset_value}",
                        weight=2.0 if finding_node.data.get("severity") in ("critical", "high") else 1.0,
                    )
                    graph.add_edge(edge)

    def _add_credential_edges(self, graph: AssetRelationshipGraph):
        """Add edges from credentials to assets."""
        # Would need credential-to-asset mapping

    def _add_endpoint_edges(self, graph: AssetRelationshipGraph):
        """Add edges from endpoints to assets."""
        for ep_node in graph.nodes.values():
            if ep_node.node_type != NodeType.ENDPOINT:
                continue
            # Would need endpoint-to-asset mapping

    def _add_crown_jewel_edges(self, graph: AssetRelationshipGraph):
        """Add edges leading to crown jewels."""
        # Connect findings to crown jewels
        crown_jewels = [n for n in graph.nodes.values() if n.node_type == NodeType.CROWN_JEWEL]
        findings = [n for n in graph.nodes.values() if n.node_type == NodeType.FINDING]

        for cj in crown_jewels:
            cj_asset = cj.data.get("asset_value") or cj.data.get("asset_id")
            if not cj_asset:
                continue

            for finding in findings:
                finding_url = finding.data.get("url", "")
                if cj_asset in finding_url:
                    edge = GraphEdge(
                        id=f"edge:{hashlib.md5(f'{finding.id}->{cj.id}'.encode()).hexdigest()[:8]}",
                        source_id=finding.id,
                        target_id=cj.id,
                        edge_type=EdgeType.LEADS_TO,
                        label="leads to crown jewel",
                        weight=3.0,
                    )
                    graph.add_edge(edge)

    def _add_network_edges(self, graph: AssetRelationshipGraph):
        """Add network edges."""

    def _add_certificate_edges(self, graph: AssetRelationshipGraph):
        """Add certificate edges."""
