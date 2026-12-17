"""SPEC 29 — Attack Path Intelligence Enhancement.

Correlates confirmed findings, candidate weaknesses and their evidence links
into a directed attack-path graph. Nodes are assets/findings; edges express
"chains-into" relationships derived from shared location/host and finding
links. Paths are scored by severity and confidence so the GUI can surface the
most exploitable chains first. Pure analysis over stored data — no network.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.db import Database

SEVERITY_WEIGHT = {"critical": 40, "high": 30, "medium": 20, "low": 10,
                   "info": 5}


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class AttackPathEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> AttackPathEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        ap = data.get("attack_path")
        nested = ap if isinstance(ap, dict) else {}
        if name in nested:
            return nested[name]
        settings = data.get("settings")
        nested_settings = settings if isinstance(settings, dict) else {}
        return nested_settings.get(name, default)

    def build(self, limit: int = 200) -> dict:
        findings = self.db.list_security_findings(self.program_id,
                                                  limit=limit)
        candidates = self.db.list_vuln_candidates(self.program_id,
                                                  limit=limit)
        nodes: dict[str, dict] = {}
        edges: list[dict] = []
        for f in findings:
            nid = f"finding:{f.get('id')}"
            loc = (f.get("location") or f.get("asset")
                   or f.get("endpoint") or "")
            nodes[nid] = {"id": nid, "kind": "finding",
                          "label": f.get("title") or nid,
                          "severity": (f.get("severity") or "info").lower(),
                          "location": loc,
                          "service": f.get("service") or ""}
        for c in candidates:
            nid = f"candidate:{c.get('id')}"
            nodes[nid] = {"id": nid, "kind": "candidate",
                          "label": c.get("class") or nid,
                          "severity": "medium",
                          "location": c.get("location") or "",
                          "service": c.get("class") or ""}
        # Chain candidates into findings that share a location host.
        by_host: dict[str, list[str]] = {}
        for nid, n in nodes.items():
            host = (n.get("location") or "").split("//")[-1].split("/")[0]
            if host:
                by_host.setdefault(host, []).append(nid)
        for host, ids in by_host.items():
            if len(ids) < 2:
                continue
            for a in ids:
                for b in ids:
                    if a >= b:
                        continue
                    edges.append({"from": a, "to": b, "via": "shared_host",
                                  "host": host})
        # Finding links add explicit candidate->finding edges.
        for c in candidates:
            cid = f"candidate:{c.get('id')}"
            for link in self.db.list_finding_links(
                    self.program_id, candidate_id=int(c.get("id") or 0)):
                fid = f"finding:{link.get('finding_id')}"
                if fid in nodes:
                    edges.append({"from": cid, "to": fid,
                                  "via": "finding_link"})
        paths = self._rank_paths(nodes, edges, limit)
        return {"program_id": self.program_id, "nodes": list(nodes.values()),
                "edges": edges, "paths": paths,
                "count": len(nodes), "generated_at": _now()}

    def _rank_paths(self, nodes: dict, edges: list[dict],
                    limit: int) -> list[dict]:
        adj: dict[str, list[str]] = {}
        for e in edges:
            adj.setdefault(e["from"], []).append(e["to"])
        weight = {nid: SEVERITY_WEIGHT.get(n.get("severity", "info"), 5)
                  for nid, n in nodes.items()}
        best: dict[str, int] = {}
        # The naive "enumerate every simple path" walk is factorial in the size
        # of each shared-host clique and hangs the request. Bound the traversal
        # by depth and a global step budget so build() stays responsive; the
        # per-node best score is still a useful ranking signal.
        max_depth = int(self._conf("path_max_depth", 6) or 6)
        step_budget = int(self._conf("path_step_budget", 200000) or 200000)
        steps = 0

        def walk(node: str, score: int, seen: set[str], depth: int) -> None:
            nonlocal steps
            best[node] = max(best.get(node, 0), score)
            if depth >= max_depth:
                return
            for nxt in adj.get(node, []):
                if nxt in seen:
                    continue
                steps += 1
                if steps > step_budget:
                    return
                walk(nxt, score + weight.get(nxt, 5), seen | {nxt}, depth + 1)

        for start in nodes:
            if steps > step_budget:
                break
            walk(start, weight.get(start, 5), {start}, 0)
        ranked = sorted(best.items(), key=lambda kv: kv[1], reverse=True)
        return [{"node": nid, "score": score,
                 "label": nodes[nid].get("label"),
                 "severity": nodes[nid].get("severity")}
                for nid, score in ranked[:limit]]


__all__ = ["AttackPathEngine"]