"""Report export — JSON, CSV, Markdown, SARIF, HTML, XML, optional PDF/screenshots."""

from __future__ import annotations

import csv
import json
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Template

from ..version import VERSION

MARKDOWN_TEMPLATE = """# Subdomain Takeover Scan Report

**Root(s):** {{ roots | join(", ") }}
**Generated:** {{ generated }}
**Summary:** {{ summary.total }} subdomains · {{ summary.candidates }} candidates · {{ summary.confirmed }} confirmed · {{ summary.manual }} need review · {{ summary.elapsed }}

{% if findings %}
## Confirmed / Needs Review

| Subdomain | Service | Target | Status | Confidence | HTTP | Severity |
|-----------|---------|--------|--------|------------|------|----------|
{% for f in findings %}
| {{ f.subdomain }} | {{ f.matched_service }} | {{ f.final_target }} | {{ f.status }} | {{ f.confidence }} | {{ f.http_status }} | {{ f.risk.severity if f.risk else "-" }} |
{% endfor %}
{% else %}
_No findings._
{% endif %}

{% if evidence %}
## Evidence

{% for e in evidence %}
### {{ e.subdomain }} ({{ e.matched_service }})

```
{{ e.evidence }}
```
{% endfor %}
{% endif %}
"""

HTML_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8">
<title>Subdomain Takeover Report</title>
<style>
body{font-family:system-ui,Arial;margin:2rem;color:#111}
table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #ccc;padding:6px 8px;font-size:14px;text-align:left}
th{background:#f3f3f3}
.crit{color:#7c0000;font-weight:bold}.high{color:#b00020}.med{color:#b06f00}.low{color:#555}
pre{background:#f7f7f7;padding:8px;overflow:auto;border:1px solid #eee}
</style></head><body>
<h1>Subdomain Takeover Report</h1>
<p><b>Roots:</b> {{ roots | join(", ") }}<br>
<b>Generated:</b> {{ generated }}<br>
<b>Summary:</b> {{ summary.total }} subdomains · {{ summary.candidates }} candidates ·
{{ summary.confirmed }} confirmed · {{ summary.manual }} need review · {{ summary.elapsed }}s</p>
{% if findings %}
<table><tr><th>Subdomain</th><th>Service</th><th>Target</th><th>Status</th>
<th>Confidence</th><th>HTTP</th><th>Severity</th></tr>
{% for f in findings %}
<tr><td>{{ f.subdomain }}</td><td>{{ f.matched_service }}</td><td>{{ f.final_target }}</td>
<td>{{ f.status }}</td><td>{{ f.confidence }}</td><td>{{ f.http_status }}</td>
<td class="{{ f.risk.severity if f.risk else '' }}">{{ f.risk.severity if f.risk else "-" }}</td></tr>
{% endfor %}</table>
{% else %}<p>No findings.</p>{% endif %}
{% if evidence %}<h2>Evidence</h2>{% for e in evidence %}
<h3>{{ e.subdomain }} ({{ e.matched_service }})</h3><pre>{{ e.evidence }}</pre>{% endfor %}{% endif %}
</body></html>
"""


def _xml_report(roots: list[str], summary: dict, findings: list[dict]) -> str:
    rows = []
    for f in findings:
        rows.append(
            "    <finding>"
            f"<subdomain>{escape(str(f.get('subdomain') or ''))}</subdomain>"
            f"<service>{escape(str(f.get('matched_service') or f.get('service') or ''))}</service>"
            f"<target>{escape(str(f.get('final_target') or f.get('target') or ''))}</target>"
            f"<status>{escape(str(f.get('status') or ''))}</status>"
            f"<confidence>{escape(str(f.get('confidence')))}</confidence>"
            f"<severity>{escape((f.get('risk') or {}).get('severity', 'informational'))}</severity>"
            "</finding>")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<report roots="{escape(",".join(roots))}" '
        f'total="{summary["total"]}" confirmed="{summary["confirmed"]}" '
        f'manual="{summary["manual"]}">\n'
        + "\n".join(rows) + "\n</report>\n")


class Report:
    def __init__(self, report_dir: str | Path):
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _stamp(self) -> str:
        return datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

    def save(self, roots: list[str], results: list[dict], elapsed: float) -> dict:
        stamp = self._stamp()
        # Normalize takeover-shaped keys so hunt/security findings (which use
        # service/class/title/target) render instead of KeyError-ing on
        # matched_service/subdomain/status.
        for r in results:
            if not r.get("matched_service"):
                r["matched_service"] = (r.get("service") or r.get("class")
                                        or r.get("vuln_class") or r.get("title"))
            if not r.get("subdomain"):
                r["subdomain"] = r.get("target") or r.get("host") or r.get("url") or ""
            if not r.get("status"):
                r["status"] = "vulnerable"
            if not r.get("final_target"):
                r["final_target"] = r.get("target") or r.get("endpoint") or r.get("url")
        findings = [r for r in results if r.get("status") in ("vulnerable", "needs_manual_verification")]
        confirmed = [r for r in results if r.get("status") == "vulnerable"]
        manual = [r for r in results if r.get("status") == "needs_manual_verification"]
        candidates = [r for r in results if r.get("matched_service")]
        summary = {
            "total": len(results),
            "candidates": len(candidates),
            "confirmed": len(confirmed),
            "manual": len(manual),
            "elapsed": round(elapsed, 2),
        }

        json_path = self.dir / f"scan_{stamp}.json"
        json_path.write_text(json.dumps(
            {"roots": roots, "summary": summary, "results": results}, indent=2),
            encoding="utf-8")

        csv_path = self.dir / f"scan_{stamp}.csv"
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["subdomain", "final_target", "matched_service", "status",
                             "confidence", "http_status", "severity", "proof_level",
                             "proof_score", "validated"])
            for r in results:
                proof = r.get("proof") or {}
                val = r.get("validation") or {}
                writer.writerow([r.get("subdomain"), r.get("final_target"), r.get("matched_service"),
                                 r.get("status"), r.get("confidence"), r.get("http_status"),
                                 (r.get("risk") or {}).get("severity", "informational"),
                                 proof.get("level"), proof.get("score"),
                                 val.get("stable")])

        md_path = self.dir / f"scan_{stamp}.md"
        md = Template(MARKDOWN_TEMPLATE).render(
            roots=roots, generated=datetime.now(UTC).isoformat(),
            summary=summary, findings=findings,
            evidence=[f for f in findings if f.get("evidence")])
        md_path.write_text(md, encoding="utf-8")

        html_path = self.dir / f"scan_{stamp}.html"
        html_path.write_text(Template(HTML_TEMPLATE, autoescape=True).render(
            roots=roots, generated=datetime.now(UTC).isoformat(),
            summary=summary, findings=findings,
            evidence=[f for f in findings if f.get("evidence")]), encoding="utf-8")

        xml_path = self.dir / f"scan_{stamp}.xml"
        xml_path.write_text(_xml_report(roots, summary, findings), encoding="utf-8")

        sarif_path = self.dir / f"scan_{stamp}.sarif"
        sarif_path.write_text(json.dumps(self._sarif(roots, findings), indent=2),
                              encoding="utf-8")

        out = {"json": str(json_path), "csv": str(csv_path), "markdown": str(md_path),
               "html": str(html_path), "xml": str(xml_path), "sarif": str(sarif_path),
               "summary": summary}

        pdf = self._maybe_pdf(stamp, roots, summary, findings)
        if pdf:
            out["pdf"] = pdf
        return out

    def append_program_timeline(self, markdown_path: str | Path,
                                db, program_id: int) -> None:
        """Append a program timeline appendix to a generated markdown report."""
        path = Path(markdown_path)
        if not path.exists():
            return
        history = db.list_history(program_id, limit=200)
        lines = ["", "## Program Timeline", "",
                 f"**Program:** {program_id}", ""]
        for h in reversed(history):
            lines.append(f"- {h['created_at']} `{h['event']}` by "
                         f"{h.get('actor', 'system')}")
        with path.open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    def _maybe_pdf(self, stamp, roots, summary, findings) -> str | None:
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import letter
            from reportlab.lib.styles import getSampleStyleSheet
            from reportlab.platypus import (
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
        except Exception:
            return None
        try:
            pdf_path = self.dir / f"scan_{stamp}.pdf"
            doc = SimpleDocTemplate(str(pdf_path), pagesize=letter)
            styles = getSampleStyleSheet()
            story = [
                Paragraph("Subdomain Takeover Report", styles["Title"]),
                Paragraph(f"Roots: {', '.join(roots)}", styles["Normal"]),
                Paragraph(f"Confirmed: {summary['confirmed']} | "
                          f"Manual review: {summary['manual']} | "
                          f"Total: {summary['total']}", styles["Normal"]),
                Spacer(1, 12),
            ]
            if findings:
                data = [["Subdomain", "Service", "Status", "Severity", "HTTP"]]
                for f in findings:
                    data.append([f.get("subdomain") or f.get("target") or "",
                                 str(f.get("matched_service") or f.get("service") or ""),
                                 f.get("status") or "",
                                 (f.get("risk") or {}).get("severity", "-"),
                                 str(f.get("http_status"))])
                tbl = Table(data, repeatRows=1)
                tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f3f3")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]))
                story.append(tbl)
            doc.build(story)
            return str(pdf_path)
        except Exception:
            return None

    def _sarif(self, roots: list[str], findings: list[dict]) -> dict:
        rules = sorted({f["matched_service"] for f in findings if f.get("matched_service")})
        results = []
        for f in findings:
            level = "error" if f.get("status") == "vulnerable" else "warning"
            results.append({
                "ruleId": f.get("matched_service") or f.get("class") or "subdomain-takeover",
                "level": level,
                "message": {"text": f"{f.get('subdomain')} -> {f.get('final_target') or f.get('target')} "
                                    f"({f.get('status')}, confidence={f.get('confidence')})"},
                "properties": {"subdomain": f.get("subdomain"), "status": f.get("status"),
                               "confidence": f.get("confidence"),
                               "http_status": f.get("http_status")},
            })
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": {"driver": {"name": "subdomain-takeover-scanner",
                                    "version": VERSION,
                                    "rules": [{"id": r, "name": r} for r in rules]}},
                "results": results,
                "invocations": [{"executionSuccessful": True}],
                "properties": {"roots": roots},
            }],
        }

    def save_asset_report(self, db, program_id: int,
                          out_dir: str | Path | None = None) -> dict:
        """Write asset intelligence pages as JSON, Markdown, and HTML."""
        from ..platform.recon import AssetIntelligenceEngine

        engine = AssetIntelligenceEngine.for_program(db, program_id)
        snapshot = engine.snapshot()
        out = Path(out_dir or self.dir)
        out.mkdir(parents=True, exist_ok=True)
        stamp = self._stamp()
        paths = {}
        json_path = out / f"assets_{stamp}.json"
        json_path.write_text(json.dumps(snapshot, indent=2, default=str),
                             encoding="utf-8")
        paths["json"] = str(json_path)
        lines = [f"# Asset Intelligence {program_id}", ""]
        for a in snapshot["assets"]:
            lines.append(
                f"## {a['value']} ({a['type']})")
            lines.append(
                f"- criticality: {a['criticality']}")
            lines.append(f"- owner: {a['owner'] or '-'}")
            lines.append(f"- tags: {', '.join(a['tags']) or '-'}")
            lines.append(
                f"- relations: {len(a['relations'])}")
            lines.append("")
        md_path = out / f"assets_{stamp}.md"
        md_path.write_text("\n".join(lines), encoding="utf-8")
        paths["markdown"] = str(md_path)
        rows = "".join(
            f"<tr><td>{a['value']}</td><td>{a['type']}</td>"
            f"<td>{a['criticality']}</td><td>{a['owner']}</td>"
            f"<td>{', '.join(a['tags'])}</td></tr>"
            for a in snapshot["assets"])
        html_path = out / f"assets_{stamp}.html"
        html_path.write_text(
            "<html><body><h1>Asset Intelligence</h1>"
            f"<table><tr><th>Asset</th><th>Type</th><th>Criticality</th>"
            f"<th>Owner</th><th>Tags</th></tr>{rows}</table></body></html>",
            encoding="utf-8")
        paths["html"] = str(html_path)
        return paths

    def save_parameter_report(self, db, program_id: int,
                              out_dir: str | Path | None = None) -> dict:
        """Write parameter intelligence (JSON + Markdown) and return paths."""
        rows = db.list_parameter_intel(program_id, limit=100000)
        stats = db.parameter_intel_stats(program_id)
        out = Path(out_dir or self.dir)
        out.mkdir(parents=True, exist_ok=True)
        stamp = self._stamp()
        paths = {}
        json_path = out / f"parameters_{stamp}.json"
        json_path.write_text(
            json.dumps({"stats": stats, "parameters": rows}, indent=2,
                       default=str), encoding="utf-8")
        paths["json"] = str(json_path)
        lines = [f"# Parameter Intelligence {program_id}", "",
                 f"- total: {stats['total']}",
                 f"- by risk: {stats['by_risk']}",
                 f"- by category: {stats['by_category']}", "",
                 "| Risk | Category | Location | Method | Name | Endpoint |",
                 "|------|----------|----------|--------|------|----------|"]
        for r in rows:
            lines.append(
                f"| {r['risk']} | {r['category']} | {r['location']} | "
                f"{r['method']} | {r['name']} | {r['endpoint']} |")
        md_path = out / f"parameters_{stamp}.md"
        md_path.write_text("\n".join(lines), encoding="utf-8")
        paths["markdown"] = str(md_path)
        return paths

    def _save_rows_report(self, name: str, title: str, rows: list[dict],
                          out_dir: str | Path | None = None) -> dict:
        """Write a row set as JSON + Markdown and return the paths."""
        out = Path(out_dir or self.dir)
        out.mkdir(parents=True, exist_ok=True)
        stamp = self._stamp()
        paths = {}
        json_path = out / f"{name}_{stamp}.json"
        json_path.write_text(json.dumps(rows, indent=2, default=str),
                             encoding="utf-8")
        paths["json"] = str(json_path)
        lines = [f"# {title}", ""]
        if rows:
            headers = list(rows[0].keys())
            lines.append("| " + " | ".join(headers) + " |")
            lines.append("|" + "|".join("---" for _ in headers) + "|")
            for r in rows:
                lines.append("| " + " | ".join(
                    str(r.get(h, "")) for h in headers) + " |")
        else:
            lines.append("_No data._")
        md_path = out / f"{name}_{stamp}.md"
        md_path.write_text("\n".join(lines), encoding="utf-8")
        paths["markdown"] = str(md_path)
        return paths

    def save_http_report(self, db, program_id: int,
                         out_dir: str | Path | None = None) -> dict:
        """Write HTTP analysis observations (JSON + Markdown) and return paths."""
        rows = db.list_http_observations(program_id, limit=100000)
        return self._save_rows_report("http", f"HTTP Analysis {program_id}",
                                      rows, out_dir)

    def save_js_report(self, db, program_id: int,
                       out_dir: str | Path | None = None) -> dict:
        """Write JavaScript analysis files (JSON + Markdown) and return paths."""
        rows = db.list_js_files(program_id, limit=100000)
        return self._save_rows_report("js", f"JavaScript Analysis {program_id}",
                                      rows, out_dir)

    def save_network_report(self, db, program_id: int,
                            out_dir: str | Path | None = None) -> dict:
        """Write the port-discovery service inventory (JSON + Markdown)."""
        rows = db.list_network_services(program_id, limit=100000)
        scores: dict[tuple[str, int], int] = {}
        try:
            for exp in db.list_network_exposures(program_id, limit=100000):
                evidence = exp.get("evidence") or {}
                if isinstance(evidence, str):
                    try:
                        evidence = json.loads(evidence)
                    except (TypeError, ValueError):
                        evidence = {}
                key = (exp.get("asset_value", ""),
                       int(evidence.get("port") or 0))
                scores[key] = max(scores.get(key, 0),
                                  int(exp.get("score") or 0))
        except Exception:
            scores = {}
        enriched = []
        for row in rows:
            item = dict(row)
            item["exposure_score"] = scores.get(
                (row.get("asset_value", ""), int(row.get("port") or 0)), 0)
            enriched.append(item)
        return self._save_rows_report(
            "network", f"Network Services {program_id}", enriched, out_dir)

    def save_mobile_report(self, db, program_id: int,
                           out_dir: str | Path | None = None) -> dict:
        """Write mobile app inventory + component exposure (JSON + Markdown)."""
        rows: list[dict] = []
        try:
            apps = db.list_mobile_apps(program_id, limit=1000)
        except Exception:
            apps = []
        try:
            comps = db.list_mobile_components(program_id, limit=5000)
        except Exception:
            comps = []
        by_id = {a.get("id"): a.get("package_name") or "" for a in apps}
        for app in apps:
            rows.append({
                "section": "mobile_app",
                "package_name": app.get("package_name") or "",
                "label": app.get("label") or "",
                "version": app.get("version_name") or "",
                "target_sdk": app.get("target_sdk") or "",
                "debuggable": app.get("debuggable"),
                "allow_backup": app.get("allow_backup"),
                "cleartext": app.get("uses_cleartext_traffic"),
                "sha256": str(app.get("sha256") or "")[:16],
                "hosts": ", ".join(app.get("hosts") or []),
                "framework": app.get("framework") or "",
                "risk_score": app.get("risk_score"),
                "risk_band": app.get("risk_band") or "",
                "platform": app.get("platform") or "android",
            })
        for comp in comps:
            if not comp.get("exported"):
                continue
            rows.append({
                "section": "mobile_component",
                "package_name": by_id.get(comp.get("app_id"), ""),
                "kind": comp.get("kind") or "",
                "name": comp.get("name") or "",
                "permission": comp.get("permission") or "",
                "authorities": comp.get("authorities") or "",
                "grant_uri_permissions": comp.get("grant_uri_permissions"),
            })
        return self._save_rows_report("mobile", f"Mobile Security {program_id}",
                                      rows, out_dir)

    def save_unified_report(self, db, program_id: int,
                            out_dir: str | Path | None = None) -> dict:
        """Write the unified assessment model (Phase 10).

        One report over the shared knowledge model — assets, services,
        technologies, findings, evidence — instead of per-module
        formats. Rows carry a ``section`` column so JSON/Markdown
        consumers can regroup without module-specific code.
        """
        from ..platform.contracts.knowledge import KnowledgeService

        rows: list[dict] = []
        snapshot = KnowledgeService(db).snapshot(program_id)
        for kind, section in snapshot["kinds"].items():
            rows.append({"section": "knowledge", "kind": kind,
                         "asset": "", "detail": "",
                         "count": section["count"]})
        try:
            for service in db.list_network_services(program_id, limit=500):
                rows.append({
                    "section": "service",
                    "kind": service.get("service") or "",
                    "asset": service.get("asset_value") or "",
                    "detail": (f"{service.get('port') or ''}/"
                               f"{service.get('protocol') or ''} "
                               f"{service.get('category') or ''} "
                               f"risk={service.get('risk_level') or ''}"),
                    "count": 1})
        except Exception:
            pass
        try:
            for tech in db.list_technology_stacks(program_id, limit=500):
                rows.append({
                    "section": "technology",
                    "kind": tech.get("name") or "",
                    "asset": tech.get("asset_value") or "",
                    "detail": str(tech.get("version") or ""),
                    "count": 1})
        except Exception:
            pass
        try:
            for finding in db.list_findings(limit=500,
                                            program_id=program_id):
                rows.append({
                    "section": "finding",
                    "kind": (finding.get("title") or finding.get("name")
                             or finding.get("vuln_class") or ""),
                    "asset": (finding.get("asset") or finding.get("service")
                              or ""),
                    "detail": (f"severity={finding.get('severity') or ''} "
                               f"status={finding.get('status') or ''}"),
                    "count": 1})
        except Exception:
            pass
        try:
            for cand in db.list_vuln_candidates(program_id, limit=500):
                rows.append({
                    "section": "candidate",
                    "kind": cand.get("vuln_class") or "",
                    "asset": cand.get("location") or "",
                    "detail": (f"status={cand.get('status') or ''} "
                               f"confidence={cand.get('confidence') or ''} "
                               f"rule={cand.get('rule') or ''}"),
                    "count": 1})
        except Exception:
            pass
        try:
            for hyp in db.list_hypotheses(program_id, limit=500):
                rows.append({
                    "section": "hypothesis",
                    "kind": hyp.get("category") or "",
                    "asset": hyp.get("url") or "",
                    "detail": (f"status={hyp.get('status') or ''} "
                               f"priority={hyp.get('priority') or ''} "
                               f"{hyp.get('statement') or ''}"[:240]),
                    "count": 1})
        except Exception:
            pass
        try:
            for ev in db.list_evidence_records(program_id, limit=500):
                rows.append({
                    "section": "evidence",
                    "kind": ev.get("kind") or ev.get("evidence_kind") or "",
                    "asset": ev.get("path") or ev.get("location") or "",
                    "detail": (f"sha256={str(ev.get('sha256') or '')[:16]} "
                               f"size={ev.get('size') or ''}"),
                    "count": 1})
        except Exception:
            pass
        try:
            for dec in db.list_reasoning_decisions(program_id, limit=200):
                rows.append({
                    "section": "reasoning",
                    "kind": dec.get("kind") or "",
                    "asset": dec.get("subject_ref") or "",
                    "detail": (f"decision={dec.get('decision') or ''} "
                               f"confidence={dec.get('confidence') or ''} "
                               f"{dec.get('rationale') or ''}"[:240]),
                    "count": 1})
        except Exception:
            pass
        try:
            for app in db.list_mobile_apps(program_id, limit=200):
                rows.append({
                    "section": "mobile_app",
                    "kind": app.get("package_name") or "",
                    "asset": app.get("label") or app.get("package_name") or "",
                    "detail": (f"v{app.get('version_name') or ''} "
                               f"targetSdk={app.get('target_sdk') or ''} "
                               f"debuggable={app.get('debuggable')} "
                               f"cleartext={app.get('uses_cleartext_traffic')} "
                               f"hosts={len(app.get('hosts') or [])}")[:240],
                    "count": 1})
        except Exception:
            pass
        return self._save_rows_report(
            "unified", f"Unified Assessment {program_id}", rows, out_dir)

    def save_executive(self, roots: list[str], results: list[dict],
                       elapsed: float) -> str:
        """Write an executive (non-technical) summary report and return its path."""
        stamp = self._stamp()
        confirmed = [r for r in results if r.get("status") == "vulnerable"]
        manual = [r for r in results if r.get("status") == "needs_manual_verification"]
        by_sev: dict[str, int] = {}
        for r in confirmed:
            sev = (r.get("risk") or {}).get("severity", "informational")
            by_sev[sev] = by_sev.get(sev, 0) + 1
        providers: dict[str, int] = {}
        for r in confirmed:
            svc = (r.get("matched_service") or r.get("service") or r.get("class")
                   or r.get("title") or "unknown")
            providers[svc] = providers.get(svc, 0) + 1
        lines = [
            "# Executive Summary — Subdomain Takeover Assessment",
            "",
            f"**Roots:** {', '.join(roots)}",
            f"**Generated:** {datetime.now(UTC).isoformat()}",
            f"**Scan duration:** {round(elapsed, 2)}s",
            "",
            "## Key Figures",
            f"- Subdomains analysed: {len(results)}",
            f"- Confirmed takeovers: {len(confirmed)}",
            f"- Awaiting manual review: {len(manual)}",
            "",
            "## Risk by Severity",
        ]
        for sev in ("critical", "high", "medium", "low", "informational"):
            if by_sev.get(sev):
                lines.append(f"- {sev.capitalize()}: {by_sev[sev]}")
        lines.append("")
        lines.append("## Affected Providers")
        for svc, n in sorted(providers.items(), key=lambda x: -x[1]):
            lines.append(f"- {svc}: {n}")
        lines += ["", "## Recommended Actions",
                  "1. Remove or re-claim dangling CNAME records for confirmed hosts.",
                  "2. Review manual-verification hosts and validate ownership.",
                  "3. Establish continuous monitoring to catch regressions."]
        path = self.dir / f"executive_{stamp}.md"
        path.write_text("\n".join(lines), encoding="utf-8")
        return str(path)

    def compare(self, previous: list[dict], current: list[dict]) -> dict:
        """Compare two result sets and return added/removed/changed/new-risk deltas."""
        def _key(r: dict) -> str:
            return str(r.get("subdomain") or r.get("target") or r.get("host") or "")
        prev = {_key(r): r for r in previous if _key(r)}
        curr = {_key(r): r for r in current if _key(r)}
        added = [h for h in curr if h not in prev]
        removed = [h for h in prev if h not in curr]
        changed = [h for h in curr if h in prev
                   and prev[h].get("status") != curr[h].get("status")]
        new_risk = [h for h in curr
                    if curr[h].get("status") in ("vulnerable", "needs_manual_verification")
                    and prev.get(h, {}).get("status") not in
                    ("vulnerable", "needs_manual_verification")]
        return {"added": added, "removed": removed, "changed": changed,
                "new_takeover_risk": new_risk,
                "previous_total": len(prev), "current_total": len(curr)}