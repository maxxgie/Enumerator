"""Attack Path Builder — Build attack paths from DB intelligence."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, cast

from ...core.db import Database
from .graph import AttackPathGraph, calculate_path_score


@dataclass
class AttackPathBuilder:
    """Build attack paths from database intelligence."""
    
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    
    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> AttackPathBuilder:
        return cls(db=db, program_id=program_id, cfg=cfg or {})
    
    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested_cfg = data.get("attack_path")
        nested = nested_cfg if isinstance(nested_cfg, dict) else {}
        if name in nested:
            return nested[name]
        settings_cfg = data.get("settings")
        settings = settings_cfg if isinstance(settings_cfg, dict) else {}
        return settings.get(name, default)
    
    def build(self, limit: int = 50, max_depth: int = 6) -> list[dict]:
        """Build attack paths from DB intelligence."""
        # Gather all intelligence
        assets = self._get_assets()
        findings = self._get_findings()
        technologies = self._get_technologies()
        credentials = self._get_credentials()
        relations = self._get_relations()
        crown_jewels = self._get_crown_jewels()
        
        # Build graph
        graph = AttackPathGraph()
        node_map: dict[str, dict[str, Any]] = {}
        
        # Add crown jewel nodes (highest priority targets)
        for cj in crown_jewels:
            node_id = f"crown_jewel:{cj['id']}"
            graph.add_node(node_id,
                          node_type="crown_jewel",
                          label=cj.get("name") or cj.get("value") or node_id,
                          severity="critical",
                          asset_id=cj.get("id"),
                          metadata=cj)
            node_map[node_id] = {"type": "crown_jewel", "data": cj}
        
        # Add asset nodes
        for asset in assets:
            node_id = f"asset:{asset['id']}"
            criticality = asset.get("criticality", 0)
            severity = self._criticality_to_severity(criticality)
            graph.add_node(node_id,
                          node_type="asset",
                          label=asset.get("value") or node_id,
                          severity=severity,
                          asset_id=asset["id"],
                          metadata=asset)
            node_map[node_id] = {"type": "asset", "data": asset}
        
        # Add technology nodes
        for tech in technologies:
            node_id = f"tech:{tech['id']}"
            graph.add_node(node_id,
                          node_type="tech",
                          label=tech.get("name") or node_id,
                          severity="info",
                          metadata=tech)
            node_map[node_id] = {"type": "tech", "data": tech}
        
        # Add finding nodes
        for finding in findings:
            node_id = f"finding:{finding['id']}"
            severity = finding.get("severity", "info")
            graph.add_node(node_id,
                          node_type="finding",
                          label=finding.get("title") or finding.get("class") or node_id,
                          severity=severity,
                          finding_id=finding["id"],
                          metadata=finding)
            node_map[node_id] = {"type": "finding", "data": finding}
        
        # Add credential nodes
        for cred in credentials:
            node_id = f"credential:{cred['id']}"
            graph.add_node(node_id,
                          node_type="credential",
                          label=cred.get("type") or node_id,
                          severity="high",
                          metadata=cred)
            node_map[node_id] = {"type": "credential", "data": cred}
        
        # Build edges from relations
        for rel in relations:
            src_id = self._node_id_from_relation(rel, "src")
            dst_id = self._node_id_from_relation(rel, "dst")
            if src_id and dst_id and src_id in node_map and dst_id in node_map:
                graph.add_edge(src_id, dst_id,
                              relation=rel.get("relation", "chains_into"),
                              metadata=rel)
        
        # Add edges from finding links (candidates -> confirmed findings)
        finding_links = self.db.list_finding_links(self.program_id, limit=1000)
        for link in finding_links:
            src_id = f"finding:{link.get('candidate_id')}"
            dst_id = f"finding:{link.get('finding_id')}"
            if src_id in node_map and dst_id in node_map:
                graph.add_edge(src_id, dst_id,
                              relation="exploits",
                              metadata={"link_type": "finding_link"})
        
        # Add tech-to-asset edges
        for tech in technologies:
            asset_id = tech.get("asset_id")
            if asset_id:
                tech_node = f"tech:{tech['id']}"
                asset_node = f"asset:{asset_id}"
                if tech_node in node_map and asset_node in node_map:
                    graph.add_edge(tech_node, asset_node,
                                  relation="discovers",
                                  metadata={"type": "tech_asset"})
        
        # Find paths from findings/credentials to crown jewels
        paths = []
        source_nodes = [nid for nid, info in node_map.items() 
                       if info["type"] in ("finding", "credential", "tech", "asset")]
        target_nodes = [nid for nid, info in node_map.items() 
                       if info["type"] == "crown_jewel"]
        
        # If no crown jewels, use high-criticality assets as targets
        if not target_nodes:
            target_nodes = [nid for nid, info in node_map.items() 
                          if info["type"] == "asset" 
                          and info["data"].get("criticality", 0) >= 3]
        
        for source in source_nodes:
            for target in target_nodes:
                found_paths = graph.find_paths(source, target, max_depth=max_depth)
                for path in found_paths:
                    path_nodes = [graph.get_node(nid) for nid in path if graph.get_node(nid) is not None]
                    path_edges = []
                    for i in range(len(path) - 1):
                        edges = graph.get_edges(path[i], "out")
                        for edge in edges:
                            if edge["to"] == path[i + 1]:
                                path_edges.append(edge)
                                break
                    
                    score = calculate_path_score(cast(list[dict[Any, Any]], path_nodes), path_edges)
                    paths.append({
                        "nodes": [{"id": nid, **cast(dict[Any, Any], graph.get_node(nid))} for nid in path if graph.get_node(nid) is not None],
                        "edges": path_edges,
                        "score": score,
                        "length": len(path),
                        "source_type": node_map[source]["type"],
                        "target_type": node_map[target]["type"],
                    })
        
        # Sort by score descending and limit
        paths.sort(key=lambda p: cast(float, p.get("score", 0)), reverse=True)
        return paths[:limit]
    
    def _get_assets(self) -> list[dict]:
        """Get assets from intelligence store."""
        try:
            from ..intel.intelligence import IntelStore
            store = IntelStore.for_program(self.db, self.program_id)
            scores = store.db.list_scores(self.program_id, limit=500)
            return scores
        except Exception:
            return []
    
    def _get_findings(self) -> list[dict]:
        """Get security findings."""
        try:
            return self.db.list_security_findings(
                program_id=self.program_id, limit=500)
        except Exception:
            return []
    
    def _get_technologies(self) -> list[dict]:
        """Get technology detections."""
        return []
    
    def _get_credentials(self) -> list[dict]:
        """Get discovered credentials/secrets."""
        try:
            # Look for credential findings
            findings = self.db.list_security_findings(
                program_id=self.program_id, limit=500)
            creds = []
            for f in findings:
                if f.get("title", "").lower() in ("credential", "secret", "api_key", "password"):
                    creds.append(f)
                # Also check evidence for credential patterns
                if f.get("evidence_id"):
                    evidence = self.db.get_evidence(f["evidence_id"])
                    if evidence and "credential" in (evidence.get("description") or "").lower():
                        creds.append(f)
            return creds
        except Exception:
            return []
    
    def _get_relations(self) -> list[dict]:
        """Get asset relations."""
        try:
            from ..intel.intelligence import IntelStore
            store = IntelStore.for_program(self.db, self.program_id)
            return store.db.list_relations(self.program_id, limit=1000)
        except Exception:
            return []
    
    def _get_crown_jewels(self) -> list[dict]:
        """Get crown jewel assets (high criticality targets)."""
        try:
            from ..intel.intelligence import IntelStore
            store = IntelStore.for_program(self.db, self.program_id)
            assets = store.db.list_scores(self.program_id, limit=500)
            return [a for a in assets if a.get("criticality", 0) >= 4]
        except Exception:
            return []
    
    def _criticality_to_severity(self, criticality: int) -> str:
        """Map criticality (0-5) to severity."""
        if criticality >= 4:
            return "critical"
        elif criticality >= 3:
            return "high"
        elif criticality >= 2:
            return "medium"
        elif criticality >= 1:
            return "low"
        return "info"
    
    def _node_id_from_relation(self, rel: dict, prefix: str) -> str | None:
        """Generate node ID from relation."""
        rel_type = rel.get(f"{prefix}_type", "")
        rel_value = rel.get(f"{prefix}_value", "")
        rel_id = rel.get(f"{prefix}_id")
        
        if rel_type == "asset" or rel_type == "domain" or rel_type == "subdomain":
            return f"asset:{rel_id or hash(rel_value) % 1000000}"
        elif rel_type == "finding":
            return f"finding:{rel_id or hash(rel_value) % 1000000}"
        elif rel_type == "technology":
            return f"tech:{rel_id or hash(rel_value) % 1000000}"
        return None
    
    def persist_paths(self, paths: list[dict]) -> list[int]:
        """Persist attack paths to database."""
        path_ids: list[int] = []
        for path_data in paths:
            path_id = self.db.create_attack_path(
                program_id=self.program_id,
                name=f"path_{len(path_ids) + 1}",
                score=path_data["score"],
                metadata={
                    "length": path_data["length"],
                    "source_type": path_data["source_type"],
                    "target_type": path_data["target_type"],
                }
            )
            
            # Persist nodes
            node_id_map = {}  # graph node id -> db node id
            for order, node in enumerate(path_data["nodes"]):
                db_node_id = self.db.add_attack_path_node(
                    path_id=path_id,
                    node_type=node.get("node_type", "asset"),
                    label=node.get("label", node["id"]),
                    severity=node.get("severity", "info"),
                    asset_id=node.get("asset_id"),
                    finding_id=node.get("finding_id"),
                    metadata={k: v for k, v in node.items() 
                             if k not in ("id", "node_type", "label", "severity", "asset_id", "finding_id")},
                    order=order
                )
                node_id_map[node["id"]] = db_node_id
            
            # Persist edges
            for order, edge in enumerate(path_data["edges"]):
                src_db_id = node_id_map.get(edge.get("from") or edge.get("source"))
                dst_db_id = node_id_map.get(edge.get("to") or edge.get("target"))
                if src_db_id and dst_db_id:
                    self.db.add_attack_path_edge(
                        path_id=path_id,
                        src_node_id=src_db_id,
                        dst_node_id=dst_db_id,
                        relation=edge.get("relation", "chains_into"),
                        metadata={k: v for k, v in edge.items() 
                                 if k not in ("from", "to", "source", "target", "relation")},
                        order=order
                    )
            
            path_ids.append(path_id)
        
        return path_ids


__all__ = ["AttackPathBuilder"]