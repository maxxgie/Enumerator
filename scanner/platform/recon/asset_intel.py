from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope, ScopeError
from ..infra import classify_ip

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
    return datetime.now(UTC).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def parse_certificate_pem(pem: str) -> dict:
    """Parse a PEM certificate into the asset certificate record shape."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName).value
        sans = ext.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass
    return {
        "serial": str(cert.serial_number),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "sans": sans,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


@dataclass
class AssetIntelligenceEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> AssetIntelligenceEngine:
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
                 "criticality": criticality, "tags": sorted(tags)},
                asset_id=target.get("id"))
            self.db.add_timeline(self.program_id, host, "asset_enriched",
                                 source="asset_intel",
                                 asset_id=target.get("id"))
        snapshot = self.snapshot()
        self.db.record_intel(self.program_id, root, "asset_snapshot",
                             "asset_intel", 100, snapshot)
        return {"root": root, "assets": len(targets),
                "relations": len(relations), "snapshot": snapshot}

    def ingest_results(self, root: str, results: list[dict]) -> dict:
        """Write discovery results into the program asset graph."""
        root = self._guard(root)
        count = 0
        for r in results:
            host = normalize_asset(r.get("subdomain", ""))
            if not host or not valid_hostname(host):
                continue
            try:
                host = self._guard(host)
            except ScopeError:
                continue
            status = r.get("status", "unknown")
            metadata = {
                "status": status,
                "service": r.get("matched_service"),
                "final_target": r.get("final_target"),
                "severity": (r.get("risk") or {}).get("severity"),
                "source": "discovery",
            }
            self.db.upsert_target(self.program_id, host, "subdomain",
                                  metadata=metadata)
            self.db.record_asset_history(
                self.program_id, host, "asset_observed", metadata)
            self.db.add_timeline(self.program_id, host, "asset_observed",
                                 source="discovery")
            count += 1
        return {"root": root, "ingested": count}

    def dns_zone_diff(self, host: str) -> dict:
        """Return current DNS records and the previous observed zone."""
        host = normalize_asset(host)
        current = self.db.list_dns(host, limit=200)
        history = self.db.list_asset_history(
            self.program_id, host, limit=200)
        previous: list = []
        for row in history:
            payload = row.get("payload") or {}
            if row.get("event") == "dns_snapshot":
                previous = payload.get("records") or []
                break
        current_set = {(r.get("record_type"), r.get("name"), r.get("value"))
                       for r in current}
        previous_set = {(r.get("record_type"), r.get("name"), r.get("value"))
                        for r in previous}
        return {"asset": host, "added": sorted(
            [list(x) for x in current_set - previous_set]),
            "removed": sorted([list(x) for x in previous_set - current_set]),
            "current": current, "previous": previous}

    def evidence(self, host: str, out_dir: str | Path) -> dict:
        """Write passive asset evidence files and return their paths."""
        host = normalize_asset(host)
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        target = self.db.get_target(self.program_id, host)
        if not target:
            raise ScopeError(f"asset not found: {host}")
        snapshot = self.snapshot()
        snapshot_path = out / f"{host}.asset.json"
        snapshot_path.write_text(
            json.dumps(snapshot, indent=2, default=str), encoding="utf-8")
        certs = self.db.list_certs(host, limit=50)
        cert_path = out / f"{host}.certs.pem"
        cert_path.write_text("".join(
            f"# {c.get('subject', '')}\n{c.get('pem', '')}\n"
            for c in certs) or "", encoding="utf-8")
        diff = self.dns_zone_diff(host)
        diff_path = out / f"{host}.dns-diff.json"
        diff_path.write_text(json.dumps(diff, indent=2), encoding="utf-8")
        graph_path = out / f"{host}.graph.json"
        graph_path.write_text(self.export_graph("json"), encoding="utf-8")
        csv_path = out / f"{host}.graph.csv"
        csv_path.write_text(self.export_graph("csv"), encoding="utf-8")
        self.db.record_asset_history(
            self.program_id, host, "evidence_exported",
            {"snapshot": str(snapshot_path), "graph": str(graph_path)})
        return {"asset": host, "snapshot": str(snapshot_path),
                "certificate_pem": str(cert_path),
                "dns_diff": str(diff_path), "graph_json": str(graph_path),
                "graph_csv": str(csv_path)}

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
                           "dns": self.db.list_dns(host, limit=50),
                           "certificates": self.db.list_certs(host, limit=20),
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