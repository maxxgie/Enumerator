"""Attack Surface Intelligence Engine.

Normalizes collected facts into source-attributed intelligence records,
relationships, timelines, scores, and a graph. Collection itself is performed by
existing discovery/verify/crawl modules; this layer never fabricates data.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope

TECH_SIGNATURES = [
    ("React", "frontend", ("react", "react-dom")),
    ("Angular", "frontend", ("ng-version", "angular")),
    ("Vue", "frontend", ("vue", "vue.js")),
    ("jQuery", "frontend", ("jquery",)),
    ("Bootstrap", "frontend", ("bootstrap",)),
    ("Node.js", "backend", ("x-powered-by: node", "node.js")),
    ("Django", "backend", ("csrfmiddlewaretoken", "django")),
    ("Laravel", "backend", ("laravel", "x-powered-by: php")),
    ("Spring", "backend", ("x-application-context", "spring")),
    ("ASP.NET", "backend", ("x-aspnet", "x-powered-by: asp.net")),
    ("PHP", "backend", ("x-powered-by: php",)),
    ("Nginx", "server", ("server: nginx",)),
    ("Apache", "server", ("server: apache",)),
    ("IIS", "server", ("server: microsoft-iis",)),
    ("MySQL", "database", ("mysql",)),
    ("PostgreSQL", "database", ("postgresql",)),
    ("MongoDB", "database", ("mongodb",)),
    ("AWS", "cloud", ("x-amz", "aws")),
    ("Azure", "cloud", ("x-azure", "azure")),
    ("Google Cloud", "cloud", ("x-goog", "google")),
    ("Cloudflare", "cloud", ("cf-ray", "cloudflare")),
]


def detect_technologies(headers: dict | None, body: str = "",
                        db: Database | None = None, program_id: int | None = None,
                        asset: str | None = None) -> list[dict]:
    blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items()).lower()
    blob += "\n" + (body or "")[:20000].lower()
    hits = []
    for name, category, needles in TECH_SIGNATURES:
        if any(n in blob for n in needles):
            hit = {"name": name, "category": category,
                   "method": "signature", "confidence": 70}
            hits.append(hit)
            if db is not None and program_id is not None and asset is not None:
                IntelStore.for_program(db, program_id).record_tech(asset, hit)
    return hits


def _now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def classify_asset(value: str, evidence: dict | None = None) -> str:
    v = normalize_asset(value)
    ev = (evidence or {}).get("matched_service", "") or ""
    if "api" in v or "api" in ev.lower():
        return "api"
    if v.replace(".", "").isdigit() or ":" in v:
        return "ip"
    if v.startswith("http"):
        return "url"
    return "subdomain"


@dataclass
class IntelStore:
    db: Database
    program_id: int
    scope: ProgramScope = field(default_factory=ProgramScope)
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> IntelStore:
        rules = db.list_scope_rules(program_id)
        return cls(db=db, program_id=program_id,
                   scope=ProgramScope.from_rules(rules), cfg=cfg or {})

    def _guard(self, asset: str) -> str:
        asset = normalize_asset(asset)
        if self.scope.rules and not self.scope.is_in_scope(asset):
            from ...core.scope import ScopeError
            raise ScopeError(f"out-of-scope intelligence target: {asset}")
        return asset

    def record(self, asset: str, kind: str, data: dict,
               source: str = "manual", confidence: int = 50) -> int:
        asset = self._guard(asset)
        self.db.add_timeline(self.program_id, asset, f"{kind}_observed",
                             source=source)
        return self.db.record_intel(self.program_id, asset, kind, source,
                                    confidence, data)

    def record_dns(self, asset: str, records: list[dict],
                   source: str = "resolver") -> int:
        import uuid
        asset = self._guard(asset)
        batch = f"batch_{uuid.uuid4().hex}"
        for r in records:
            self.db.record_dns(asset, r.get("type", "A"), r.get("name", asset),
                               r.get("value", ""), int(r.get("ttl", 0) or 0),
                               source, batch)
        self.db.add_timeline(self.program_id, asset, "dns_observed", source=source)
        return self.db.record_intel(self.program_id, asset, "dns",
                                    source, 80, {"count": len(records)})

    def record_cert(self, asset: str, cert: dict, source: str = "tls") -> int:
        asset = self._guard(asset)
        self.db.record_cert(asset, cert.get("serial", ""),
                            cert.get("subject", ""), cert.get("issuer", ""),
                            cert.get("sans", []), cert.get("not_before", ""),
                            cert.get("not_after", ""), cert.get("sha256", ""),
                             source)
        self.db.add_timeline(self.program_id, asset, "certificate_observed",
                             source=source)
        return self.db.record_intel(self.program_id, asset, "certificate",
                                    source, 85, cert)

    def record_tech(self, asset: str, tech: dict) -> int:
        asset = self._guard(asset)
        self.db.record_tech(asset, tech.get("name", ""),
                            tech.get("category", "other"),
                            tech.get("version", ""),
                            tech.get("method", "signature"),
                            int(tech.get("confidence", 50)))
        self.db.add_timeline(self.program_id, asset, "technology_observed",
                             source=tech.get("method", "signature"))
        return self.db.record_intel(self.program_id, asset, "technology",
                                    tech.get("method", "signature"),
                                    int(tech.get("confidence", 50)), tech)

    def relate(self, src_type: str, src_value: str, dst_type: str,
               dst_value: str, relation: str, confidence: int = 50) -> int:
        return self.db.relate(self.program_id, src_type,
                              normalize_asset(src_value), dst_type,
                              normalize_asset(dst_value), relation, confidence)

    def ingest_scan(self, root: str, results: list[dict],
                    source: str = "scan") -> dict:
        root = self._guard(root)
        assets = set()
        for r in results:
            host = normalize_asset(r.get("subdomain", ""))
            if not host:
                continue
            atype = classify_asset(host, r)
            if atype in ("subdomain", "domain") and not valid_hostname(host):
                continue
            assets.add(host)
            self.db.upsert_target(self.program_id, host, atype,
                                  criticality=20 if r.get("matched_service") else 0,
                                  metadata={"service": r.get("matched_service")})
            self.db.record_intel(self.program_id, host, "subdomain", source,
                                 int(r.get("confidence", 50) or 50), r)
            chain = r.get("cname_chain") or []
            for c in chain:
                self.relate("subdomain", host, "domain", c, "cname", 90)
            if r.get("final_target"):
                self.relate("subdomain", host, "domain", r["final_target"],
                            "resolves_to", 80)
            if r.get("matched_service"):
                self.relate("subdomain", host, "technology",
                            r["matched_service"], "hosted_by", 70)
            self.db.add_timeline(self.program_id, host, "asset_seen",
                                 source=source)
        return {"assets": len(assets), "records": len(results)}

    def neighbors(self, value: str) -> dict:
        value = normalize_asset(value)
        rels = self.db.list_relations(self.program_id)
        nodes = {value: {"id": value, "type": "asset"}}
        edges = []
        for r in rels:
            if r["src_value"] == value:
                nodes[r["dst_value"]] = {"id": r["dst_value"], "type": r["dst_type"]}
                edges.append({"source": value, "target": r["dst_value"],
                              "relation": r["relation"]})
            elif r["dst_value"] == value:
                nodes[r["src_value"]] = {"id": r["src_value"], "type": r["src_type"]}
                edges.append({"source": r["src_value"], "target": value,
                              "relation": r["relation"]})
        return {"nodes": list(nodes.values()), "edges": edges}

    def diff_assets(self) -> dict:
        targets = {t["value"]: t for t in self.db.list_targets(self.program_id)}
        changes = []
        for event in self.db.list_timeline(self.program_id, limit=500):
            if event["event"] in ("asset_created", "asset_removed"):
                changes.append(event)
        return {"targets": len(targets), "changes": changes}

    def score(self, asset: str) -> dict:
        asset = self._guard(asset)
        records = self.db.list_intel(self.program_id, asset_value=asset)
        tech = self.db.list_tech(asset)
        text = json.dumps(records) + json.dumps(tech)
        low = text.lower()
        exposure = 20 if any(k in low for k in ("http", "200")) else 0
        importance = 0
        reasons: list[str] = []
        for kw, pts in (("admin", 20), ("api", 15), ("auth", 15),
                        ("login", 15), ("prod", 10), ("internal", 10)):
            if kw in low:
                importance += pts
                reasons.append(f"keyword:{kw}")
        auth_presence = 15 if any(k in low for k in ("login", "auth", "sso")) else 0
        if auth_presence:
            reasons.append("authentication surface")
        tech_risk = min(30, sum(t.get("confidence", 0) // 10 for t in tech))
        if tech_risk:
            reasons.append("technology exposure")
        ports = self.db.list_port_observations(self.program_id, asset, limit=100)
        sensitive = {"ftp", "ssh", "telnet", "smtp", "smb", "rdp",
                     "mssql", "oracle", "mysql", "postgresql", "redis", "vnc"}
        network_risk = min(25, sum(5 for p in ports
                                   if (p.get("service") or "").lower() in sensitive))
        if network_risk:
            tech_risk = min(30, tech_risk + network_risk)
            reasons.append("network service exposure")
        exposures = self.db.list_network_exposures(
            self.program_id, asset, limit=100)
        exposure_risk = min(30, sum(int(e.get("score", 0)) // 10
                                    for e in exposures))
        if exposure_risk:
            tech_risk = min(30, tech_risk + exposure_risk)
            reasons.append("network exposure")
        mail_findings = self.db.list_mail_security_findings(
            self.program_id, asset, limit=100)
        mail_risk = min(20, sum(int(f.get("score", 0)) // 10
                                for f in mail_findings))
        if mail_risk:
            tech_risk = min(30, tech_risk + mail_risk)
            reasons.append("email security exposure")
        web_params = self.db.list_web_parameters(
            self.program_id, asset, limit=200)
        sensitive_params = [p for p in web_params
                            if p.get("parameter_type") in ("auth", "file")]
        web_risk = min(20, len(sensitive_params) * 3)
        robots = self.db.list_robots_entries(self.program_id, asset, limit=200)
        sensitive_robots = [r for r in robots
                            if "sensitive" in (r.get("description") or "")]
        web_risk = min(20, web_risk + len(sensitive_robots) * 2)
        if web_risk:
            tech_risk = min(30, tech_risk + web_risk)
            reasons.append("web content exposure")
        sensitivity = 15 if any(k in low for k in ("upload", "admin", "payment")) else 0
        cert = self.cert_status(asset)
        if cert.get("status") in ("expired", "expiring"):
            tech_risk = min(30, tech_risk + 10)
            reasons.append("certificate_" + cert["status"])
        targets = {t["value"]: t for t in self.db.list_targets(self.program_id)}
        importance = min(30, importance + targets.get(asset, {}).get("criticality", 0))
        total = self.db.score_asset(self.program_id, asset, min(exposure, 20),
                                    tech_risk, min(importance, 30),
                                    auth_presence, sensitivity, reasons)
        return {"asset": asset, "total": total, "reasons": reasons}

    def collect_external(self, target: str,
                         sources: list[str] | None = None) -> int:
        """Collect configured external sources and normalize their facts."""
        from ..intel.intel import Intel
        target = self._guard(target)
        client = Intel(self.db, self.cfg)
        count = 0
        try:
            for name, res in client.enumerate(target, sources).items():
                self.record(target, f"external_{name}", res, source=name,
                            confidence=60 if res.get("available") else 10)
                count += 1
                for sub in res.get("subdomains", []):
                    sub = normalize_asset(sub)
                    if not valid_hostname(sub):
                        continue
                    if self.scope.rules and not self.scope.is_in_scope(sub):
                        continue
                    self.db.upsert_target(self.program_id, sub, "subdomain")
                    self.relate("domain", target, "subdomain", sub,
                                "related", 70)
        finally:
            client.close()
        return count

    async def collect_target(self, target: str, do_http: bool = True,
                             external: bool = False,
                             sources: list[str] | None = None) -> dict:
        target = self._guard(target)
        external_count = (await asyncio.to_thread(
            self.collect_external, target, sources) if external else 0)
        from ...discovery.resolver import Resolver
        from ...verify import tls
        resolver = Resolver({})
        rec = await resolver.resolve_record(target)
        dns = []
        for rtype in ("a", "aaaa", "cname", "mx", "txt", "ns"):
            for value in rec.get(f"{rtype}_records", []):
                dns.append({"type": rtype.upper(), "value": value})
        for rtype in ("spf", "dmarc"):
            for value in rec.get(f"{rtype}_records", []):
                dns.append({"type": rtype.upper(), "value": value})
        self.record_dns(target, dns)
        for ip in rec.get("a_records", []):
            from ..infra import classify_ip
            info = classify_ip(ip)
            self.db.upsert_ip(ip, info["asn"], info["org"], info["cloud"],
                              info["cdn"])
            self.relate("subdomain", target, "ip", ip, "resolves_to", 90)
            if info["cloud"]:
                self.relate("ip", ip, "provider", info["cloud"], "hosted_by", 80)
            if info["cdn"]:
                self.relate("ip", ip, "provider", info["cdn"], "cdn", 80)
        cert = await asyncio.to_thread(tls.analyze, target, 10.0)
        if cert.get("ok"):
            self.record_cert(target, cert)
        if do_http:
            import httpx
            try:
                async with httpx.AsyncClient(timeout=15.0,
                                             follow_redirects=True) as client:
                    r = await client.get(f"https://{target}/")
                    from .tech_intel import detect as detect_tech
                    for tech in detect_tech(dict(r.headers), r.text, self.db):
                        self.record_tech(target, tech)
                    self.record(target, "http", {
                        "status": r.status_code,
                        "title": _title(r.text),
                        "server": r.headers.get("server", ""),
                    }, source="http", confidence=80)
            except Exception as exc:
                self.record(target, "http_error", {"error": str(exc)},
                            source="http", confidence=20)
        self.db.add_timeline(self.program_id, target, "intelligence_collected",
                             source="collector")
        return {"target": target, "dns": len(dns),
                "cert": bool(cert.get("ok")),
                "tech": len(self.db.list_tech(target)),
                "external": external_count}

    async def collect_target_queued(self, target: str,
                                    do_http: bool = True,
                                    external: bool = False,
                                    sources: list[str] | None = None) -> dict:
        """Collect through the durable DB queue and async worker path."""
        from ..infra.queue import AsyncWorker, DBQueue
        target = self._guard(target)
        queue_name = f"intel:{self.program_id}"
        queue = DBQueue(self.db, queue_name)
        queue.add(target)

        async def runner(root: str | None) -> dict:
            return await self.collect_target(root or target, do_http=do_http,
                                             external=external, sources=sources)

        worker = AsyncWorker(self.db, runner, f"intel-{self.program_id}",
                             queue=queue_name, poll_interval=0.1)
        await worker.run_forever(max_idle=1)
        return {"target": target, "queued": 1, "processed": worker.processed,
                "failed": worker.failed, "queue": queue_name}

    def cert_status(self, asset: str) -> dict:
        from datetime import datetime
        rows = self.db.list_certs(self._guard(asset))
        if not rows:
            return {"asset": asset, "status": "unknown"}
        latest = rows[0]
        try:
            expiry = datetime.fromisoformat(latest["not_after"])
        except Exception:
            return {"asset": asset, "status": "unknown"}
        days = (expiry - datetime.now(UTC)).days
        status = "expired" if days < 0 else ("expiring" if days <= 30 else "valid")
        return {"asset": asset, "status": status, "days": days,
                "sans": latest["sans"]}

    def discover_from_cert(self, asset: str) -> list[str]:
        rows = self.db.list_certs(asset)
        names: set[str] = set()
        for r in rows:
            names.update(n.lower().strip() for n in r.get("sans", []))
        return sorted(names)

    def changes(self, since: str | None = None) -> list[dict]:
        rows = self.db.list_timeline(self.program_id, limit=500)
        if since:
            rows = [r for r in rows if r["created_at"] >= since]
        return rows

    def graph(self) -> dict:
        rels = self.db.list_relations(self.program_id)
        nodes: dict[str, dict] = {}
        edges = []
        for r in rels:
            for t, v in ((r["src_type"], r["src_value"]),
                         (r["dst_type"], r["dst_value"])):
                nodes.setdefault(v, {"id": v, "type": t})
            edges.append({"source": r["src_value"], "target": r["dst_value"],
                          "relation": r["relation"]})
        return {"nodes": list(nodes.values()), "edges": edges}

    def report(self) -> dict:
        return {
            "program_id": self.program_id,
            "generated_at": _now(),
            "scores": self.db.list_scores(self.program_id),
            "relations": self.db.list_relations(self.program_id),
            "timeline": self.db.list_timeline(self.program_id, limit=100),
            "network": {
                "assets": self.db.list_network_assets(self.program_id),
                "scans": self.db.list_port_scans(self.program_id),
                "services": self.db.list_network_services(self.program_id),
                "banners": self.db.list_banner_evidence(self.program_id),
                "versions": self.db.list_service_versions(self.program_id),
                "exposures": self.db.list_network_exposures(self.program_id),
                "ports": self.db.list_port_observations(self.program_id),
                "fingerprints": self.db.list_service_fingerprints(self.program_id),
                "timeline": self.db.list_network_timeline(self.program_id),
            },
            "email": {
                "infrastructure": self.db.list_email_infrastructure(self.program_id),
                "findings": self.db.list_mail_security_findings(self.program_id),
                "metadata": self.db.list_domain_metadata(self.program_id),
                "whois_history": self.db.list_whois_history(self.program_id),
            },
            "web": {
                "robots": self.db.list_robots_entries(self.program_id),
                "sitemap": self.db.list_sitemap_urls(self.program_id),
                "parameters": self.db.list_web_parameters(self.program_id),
                "favicons": self.db.list_favicon_fingerprints(self.program_id),
                "technologies": self.db.list_technology_stacks(self.program_id),
            },
            "graph": self.graph(),
        }


def _title(body: str) -> str:
    import re
    m = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.IGNORECASE | re.DOTALL)
    return (m.group(1).strip() if m else "")[:200]


def render_report(report: dict, fmt: str = "json") -> str | bytes:
    if fmt == "json":
        return json.dumps(report, indent=2)
    lines = [f"# Attack Surface Intelligence — program {report['program_id']}",
             "", f"Generated: {report['generated_at']}", "", "## Risk ranking"]
    for s in report.get("scores", []):
        lines.append(f"- {s['asset_value']}: {s['total']} ({', '.join(s['reasons'])})")
    lines += ["", "## Relationships"]
    for r in report.get("relations", []):
        lines.append(f"- {r['src_value']} -{r['relation']}-> {r['dst_value']}")
    lines += ["", "## Timeline"]
    for t in report.get("timeline", []):
        lines.append(f"- {t['created_at']} {t['asset_value']} {t['event']}")
    network = report.get("network") or {}
    lines += ["", "## Network exposure"]
    for p in network.get("ports", []):
        lines.append(f"- {p['asset_value']} {p['ip']}:{p['port']}/{p['protocol']} "
                     f"{p['service'] or 'unknown'} {p['version'] or ''}".rstrip())
    for e in network.get("exposures", []):
        lines.append(f"- {e['asset_value']} {e['exposure_type']} "
                     f"{e['severity']} ({e['score']})")
    email = report.get("email") or {}
    lines += ["", "## Email security"]
    for e in email.get("infrastructure", []):
        lines.append(f"- {e['domain']} provider={e['provider'] or 'unknown'} "
                     f"policy={e['policy'] or 'none'} mx={len(e['mx'])}")
    for f in email.get("findings", []):
        lines.append(f"- {f['domain']} {f['check']} {f['severity']} "
                     f"({f['score']})")
    web = report.get("web") or {}
    lines += ["", "## Web intelligence"]
    for r in web.get("robots", []):
        lines.append(f"- {r['asset_value']} robots {r['entry_type']} "
                     f"{r['path']} {r['description']}".rstrip())
    for p in web.get("parameters", []):
        lines.append(f"- {p['asset_value']} {p['method']} {p['name']} "
                     f"{p['parameter_type']} ({p['location']})")
    for t in web.get("technologies", []):
        lines.append(f"- {t['asset_value']} {t['name']} {t['category']} "
                     f"{t['version'] or ''}".rstrip())
    md = "\n".join(lines)
    if fmt == "md":
        return md
    if fmt == "html":
        import html
        body = html.escape(md).replace("\n", "<br>")
        return ("<!doctype html><meta charset='utf-8'>"
                "<title>Attack Surface Intelligence</title>"
                f"<body style='font-family:sans-serif'>{body}</body>")
    if fmt == "pdf":
        try:
            import tempfile

            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
            path = Path(tempfile.mkdtemp()) / "intelligence.pdf"
            c = canvas.Canvas(str(path), pagesize=letter)
            y = 750
            for line in md.splitlines():
                c.drawString(50, y, line[:90])
                y -= 14
                if y < 50:
                    c.showPage()
                    y = 750
            c.save()
            return path.read_bytes()
        except Exception:
            return md.encode("utf-8")
    return md


def save_report(report: dict, out: str, fmt: str = "json") -> str:
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pdf":
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.pdfgen import canvas
            c = canvas.Canvas(str(path), pagesize=letter)
            y = 750
            for line in render_report(report, "md").splitlines():
                c.drawString(50, y, line[:90])
                y -= 14
                if y < 50:
                    c.showPage()
                    y = 750
            c.save()
            return str(path)
        except Exception:
            path.write_text(cast(str, render_report(report, "md")), encoding="utf-8")
            return str(path)
    path.write_text(cast(str, render_report(report, fmt)), encoding="utf-8")
    return str(path)