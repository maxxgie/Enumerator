"""Attack Path Scorer — Criticality scoring for attack paths."""

from __future__ import annotations

from dataclasses import dataclass, field

# Base weights for severity levels
SEVERITY_WEIGHTS = {
    "critical": 100,
    "high": 70,
    "medium": 40,
    "low": 20,
    "info": 10,
    "unknown": 5,
}

# Weights for node types (how valuable/interesting each node type is)
NODE_TYPE_WEIGHTS = {
    "crown_jewel": 100,    # High-value targets (databases, admin panels, etc.)
    "credential": 80,      # Credentials/secrets enable lateral movement
    "finding": 60,         # Confirmed vulnerabilities
    "asset": 30,           # General assets (subdomains, IPs, etc.)
    "tech": 20,            # Technology detections
    "parameter": 10,       # Input parameters
    "unknown": 5,
}

# Weights for edge relations (how dangerous each relationship type is)
RELATION_WEIGHTS = {
    "exploits": 50,              # Direct exploitation
    "chains_into": 30,           # Vulnerability chaining
    "lateral_moves_to": 40,      # Lateral movement
    "accesses": 25,              # Access/authorization
    "escalates_to": 45,          # Privilege escalation
    "exfiltrates_from": 55,      # Data exfiltration
    "discovers": 10,             # Information discovery
    "depends_on": 15,            # Dependency
    "bypasses": 35,              # Control bypass
    "unknown": 5,
}

# Mitigation factors (reduce score if mitigations exist)
MITIGATION_FACTORS = {
    "waf": 0.8,                  # WAF present
    "rate_limit": 0.9,           # Rate limiting
    "mfa": 0.7,                  # MFA enabled
    "patch_available": 0.5,      # Patch exists
    "monitoring": 0.85,          # Security monitoring
    "segmented": 0.6,            # Network segmentation
    "encrypted": 0.75,           # Encryption in transit
}


@dataclass
class PathScorer:
    """Score attack paths based on criticality factors."""
    
    config: dict = field(default_factory=dict)
    
    def __post_init__(self):
        self.config = self.config or {}
    
    def score_path(self, nodes: list[dict], edges: list[dict]) -> float:
        """Calculate overall path score."""
        if not nodes:
            return 0.0
        
        node_score = self._score_nodes(nodes)
        edge_score = self._score_edges(edges)
        
        # Path length factor (longer paths = more complex but also more impactful)
        length_factor = min(len(nodes) * 2, 30)
        
        # Diversity bonus (multiple node types = more complex attack)
        type_diversity = len(set(n.get("node_type", "unknown") for n in nodes))
        diversity_bonus = type_diversity * 5
        
        # Crown jewel bonus
        has_crown_jewel = any(n.get("node_type") == "crown_jewel" for n in nodes)
        crown_bonus = 50 if has_crown_jewel else 0
        
        # Credential chain bonus
        has_credentials = any(n.get("node_type") == "credential" for n in nodes)
        cred_bonus = 30 if has_credentials else 0
        
        # Finding chain bonus
        finding_count = sum(1 for n in nodes if n.get("node_type") == "finding")
        finding_bonus = min(finding_count * 10, 40)
        
        base_score = node_score + edge_score + length_factor + diversity_bonus
        total = base_score + crown_bonus + cred_bonus + finding_bonus
        
        # Apply mitigation reductions
        mitigation_factor = self._calculate_mitigation_factor(nodes)
        final_score = total * mitigation_factor
        
        return round(final_score, 2)
    
    def _score_nodes(self, nodes: list[dict]) -> float:
        """Score individual nodes."""
        score = 0.0
        for node in nodes:
            severity = node.get("severity", "unknown").lower()
            node_type = node.get("node_type", "unknown")
            
            severity_score = SEVERITY_WEIGHTS.get(severity, SEVERITY_WEIGHTS["unknown"])
            type_score = NODE_TYPE_WEIGHTS.get(node_type, NODE_TYPE_WEIGHTS["unknown"])
            
            # High-confidence findings get bonus
            confidence = node.get("confidence", 50) / 100.0
            confidence_multiplier = 0.5 + (confidence * 0.5)
            
            score += (severity_score + type_score) * confidence_multiplier
        
        return score
    
    def _score_edges(self, edges: list[dict]) -> float:
        """Score edge relations."""
        score = 0.0
        for edge in edges:
            relation = edge.get("relation", "unknown")
            relation_score = RELATION_WEIGHTS.get(relation, RELATION_WEIGHTS["unknown"])
            
            # Edge confidence if available
            confidence = edge.get("confidence", 50) / 100.0
            confidence_multiplier = 0.5 + (confidence * 0.5)
            
            score += relation_score * confidence_multiplier
        
        return score
    
    def _calculate_mitigation_factor(self, nodes: list[dict]) -> float:
        """Calculate combined mitigation factor."""
        factor = 1.0
        for node in nodes:
            mitigations = node.get("mitigations", [])
            if isinstance(mitigations, str):
                try:
                    mitigations = json.loads(mitigations)
                except Exception:
                    mitigations = []
            
            for mitigation in mitigations:
                mitigation_key = mitigation.lower().replace(" ", "_")
                if mitigation_key in MITIGATION_FACTORS:
                    factor *= MITIGATION_FACTORS[mitigation_key]
        
        return max(factor, 0.1)  # Floor at 10% to avoid zeroing out
    
    def score_node(self, node: dict) -> float:
        """Score a single node."""
        return self._score_nodes([node])
    
    def score_edge(self, edge: dict) -> float:
        """Score a single edge."""
        return self._score_edges([edge])
    
    def rank_paths(self, paths: list[dict]) -> list[dict]:
        """Rank paths by score descending."""
        for path in paths:
            if "score" not in path:
                path["score"] = self.score_path(
                    path.get("nodes", []),
                    path.get("edges", [])
                )
        return sorted(paths, key=lambda p: p.get("score", 0), reverse=True)
    
    def get_risk_level(self, score: float) -> str:
        """Convert numeric score to risk level."""
        if score >= 300:
            return "critical"
        elif score >= 200:
            return "high"
        elif score >= 100:
            return "medium"
        elif score >= 50:
            return "low"
        return "info"


import json


def calculate_path_score(nodes: list[dict], edges: list[dict]) -> float:
    """Convenience function to calculate path score."""
    scorer = PathScorer()
    return scorer.score_path(nodes, edges)


__all__ = [
    "MITIGATION_FACTORS",
    "NODE_TYPE_WEIGHTS",
    "RELATION_WEIGHTS",
    "SEVERITY_WEIGHTS",
    "PathScorer",
    "calculate_path_score",
]