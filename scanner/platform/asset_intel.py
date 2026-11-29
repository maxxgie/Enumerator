from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..core.db import Database
from ..core.scope import ProgramScope, ScopeError
from .infrastructure import classify_ip

CLOUD_HINTS = {
    "aws": ("amazonaws", "aws", "cloudfront"),
    "azure": ("azure", "trafficmanager", "cloudapp"),
    "gcp": ("google", "gcp", "googleusercontent"),
    "oci": ("oracle", "oci", "oraclecloud"),
    "cloudflare": ("cloudflare",),
    "fastly": ("fastly",),
}
CDN_HINTS = ("cloudflare", "fastly", "akamai", "cloudfront", "azure", "google")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


@dataclass
class AssetIntelligenceEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "AssetIntelligenceEngine":
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(
                       db.list_scope_rules(program_id)))

    def _guard(self, asset: str) -> str:
        asset = normalize_asset(asset)
        if self.scope.rules and not self.scope.is_in_scope(asset):
            raise ScopeError(f"out-of-scope asset target: {asset}")
        return asset

    def _cloud(self, host: str, cnames: list[str], ips: list[str],
               certs: list[dict]) -> str:
        blob = " ".join(cnames + [c.get("issuer", "") for c in certs]).lower()
        for name, hints in CLOUD_HINTS.items():
            if any(hint in blob for hint in hints):
                return name
        for ip in ips:
            cloud = classify_ip(ip).get("cloud", "")
            if cloud:
                return cloud.lower()
        return ""

    def _cdn(self, cnames: list[str], ips: list[str]) -> str:
        blob = " ".join(cnames).lower()
        for hint in CDN_HINTS:
            if hint in blob:
                return hint
        for ip in ips:
            cdn = classify_ip(ip).get("cdn", "")
            if cdn:
                return cdn.lower()
        return ""

    def classify(self, host: str, cloud: str, tech: list[dict]) -> str:
        value = host.lower()
        categories = {t.get("category", "") for t in tech}
        if any(word in value for word in ("api", "graphql", "rest")):
            return "api"
        if any(word in value for word in ("dev", "staging", "stage", "test")):
            return "dev"
        if any(word in value for word in ("m.", "mobile", "app")):
            return "mobile"
        if cloud or "cloud" in categories:
            return "cloud"
        if "server" in categories or value.replace(".", "").isdigit():
            return "server"
        return "website"

    def _criticality(self, host: str, asset_type: str, tags: list[str],
                     tech: list[dict], ports: list[dict],
                     score: dict | None) -> tuple[int, list[str]]:
        score_value = 20
        reasons = ["base"]
        type_weight = {"api": 20, "cloud": 15, "server": 10,
                       "mobile": 10, "dev": 5, "website": 0}
        score_value += type_weight.get(asset_type, 0)
        if type_weight.get(asset_type, 0):
            reasons.append(f"type:{asset_type}")
        keyword_weight = 0
        for word, weight in (("admin", 20), ("auth", 20), ("api", 15),
                             ("internal", 10), ("dev", 5)):
            if word in host or word in tags:
                keyword_weight = max(keyword_weight, weight)
        score_value += keyword_weight
        if keyword_weight:
            reasons.append("keyword")
        exposure = min(20, len(ports) * 4)
        score_value += exposure
        if exposure:
            reasons.append("exposure")
        tech_risk = min(20, int((score or {}).get("tech_risk", 0) / 5))
        score_value += tech_risk
        if tech_risk:
            reasons.append("tech_risk")
        if asset_type == "dev":
            reasons.append("non_production")
        return max(0, min(100, score_value)), reasons

    async def enrich(self, root: str) -> dict:
        root = self._guard(root)
        self.db.upsert_target(self.program_id, root, "domain")
        program = self.db.get_program(self.program_id) or {}
        owner = program.get("name", "")
        whois = self.db.list_whois(self.program_id, root, limit=1)
        if whois:
            owner = whois[0].get("registrant_org") or owner
        targets = self.db.list_targets(self.program_id, limit=2000)
        scores = {s["asset_value"]: s for s in self.db.list_scores(
            self.program_id, limit=2000)}
        relations: set[tuple] = set()
        for rel in self.db.list_relations(self.program_id, limit=5000):
            relations.add((rel["src_value"], rel["dst_value"],
                           rel["relation"]))
        for target in targets:
            host = target["value"]
            dns = self.db.list_dns(host, limit=200)
            certs = self.db.list_certs(host, limit=50)
            tech = self.db.list_tech(host, limit=100)
            cnames = [d["value"] for d in dns
                      if d.get("record_type") in ("CNAME", "DNAME")]
            ips = [d["value"] for d in dns
                   if d.get("record_type") in ("A", "AAAA")]
            cloud = self._cloud(host, cnames, ips, certs)
            cdn = self._cdn(cnames, ips)
            asset_type = self.classify(host, cloud, tech)
            tags = {asset_type}
            if cloud:
                tags.add(f"cloud:{cloud}")
            if cdn:
                tags.add(f"cdn:{cdn}")
            for tech_item in tech:
                name = (tech_item.get("name") or "").lower()
                if name:
                    tags.add(f"tech:{name}")
            for word in ("admin", "auth", "api", "dev", "staging", "prod"):
                if word in host:
                    tags.add(word)
            ports = self.db.list_port_observations(self.program_id, host)
            criticality, reasons = self._criticality(
                host, asset_type, sorted(tags), tech, ports, scores.get(host))
            details = dict(target.get("metadata") or {})
            details.update({"asset_type": asset_type, "cloud": cloud,
                            "cdn": cdn, "tags": sorted(tags),
                            "criticality_reasons": reasons})
            self.db.update_target(self.program_id, host, owner=owner,
                                  criticality=criticality, details=details,
                                  event="asset_enriched")
            for tag in sorted(tags):
                self.db.add_asset_tag(self.program_id, host, tag,
                                      "asset_intel")
            for cname in cnames:
                key = (host, cname, "cname")
                if key not in relations:
                    self.db.relate(self.program_id, "host", host,
                                   "host", cname, "cname", 80)
                    relations.add(key)
            for ip in ips:
                key = (host, ip, "ip")
                if key not in relations:
                    self.db.relate(self.program_id, "host", host,
                                   "ip", ip, "ip", 90)
                    relations.add(key)
                self.db.record_ip_asset(
                    self.program_id, ip,
                    classify_ip(ip).get("asn", ""),
                    classify_ip(ip).get("org", ""), [], [], "asset_intel")
            for cert in certs:
                value = cert.get("serial") or cert.get("sha256") or ""
                key = (host, value, "cert")
                if value and key not in relations:
                    self.db.relate(self.program_id, "host", host,
                                   "certificate", value, "cert", 85)
                    relations.add(key)
            for tech_item in tech:
                name = tech_item.get("name") or ""
                key = (host, name, "depends_on")
                if name and key not in relations:
                    self.db.relate(self.program_id, "host", host,
                                   "technology", name, "depends_on", 70)
                    relations.add(key)
            self.db.record_asset_history(
                self.program_id, host, "asset_enriched",
                {"type": asset_type, "cloud": cloud, "cdn": cdn,
                 "criticality": criticality, "tags": sorted(tags)})
            self.db.add_timeline(self.program_id, host, "asset_enriched",
                                 source="asset_intel")
        snapshot = self.snapshot()
        self.db.record_intel(self.program_id, root, "asset_snapshot",
                             "asset_intel", 100, snapshot)
        return {"root": root, "assets": len(targets),
                "relations": len(relations), "snapshot": snapshot}

    def snapshot(self) -> dict:
        assets = []
        for target in self.db.list_targets(self.program_id, limit=2000):
            host = target["value"]
            tags = [t["tag"] for t in self.db.list_asset_tags(
                self.program_id, host, limit=100)]
            assets.append({**target, "tags": tags,
                           "relations": self.db.list_relations(
                               self.program_id, limit=1000,
                               asset_value=host),
                           "history": self.db.list_asset_history(
                               self.program_id, host, limit=50)})
        return {"program_id": self.program_id,
                "generated_at": _now(), "assets": assets}

    def export_graph(self, fmt: str = "json") -> str:
        snapshot = self.snapshot()
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["asset", "type", "criticality", "owner",
                             "tags", "relations"])
            for asset in snapshot["assets"]:
                writer.writerow([
                    asset["value"], asset["type"], asset["criticality"],
                    asset["owner"], "|".join(asset["tags"]),
                    len(asset["relations"]),
                ])
            return buf.getvalue()
        return json.dumps(snapshot, indent=2, default=str)