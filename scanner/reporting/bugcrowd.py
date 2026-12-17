"""Bugcrowd-style per-finding report generation (spec 15).

Renders a submission-ready report (title, summary, affected asset,
description, steps to reproduce, PoC, evidence, impact, severity reasoning,
remediation, VRT category) from a persisted finding plus its linked evidence.
Secrets are redacted before rendering; output is hashed and attached as a
``FindingReport`` row. No automatic submission / vendor contact.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Template

from ..core.db import Database
from ..platform.vuln import EvidenceStore, redact

# Bugcrowd VRT category mapping (CWE id -> VRT category path).
VRT_BY_CWE = {
    "CWE-79": "Broken Access Control (BAC) -> Cross-Site Scripting (XSS)",
    "CWE-89": "Server-Side Injection -> SQL Injection",
    "CWE-94": "Server-Side Injection -> Code Injection",
    "CWE-78": "Server-Side Injection -> OS Command Injection",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-22": "Broken Access Control (BAC) -> Path Traversal",
    "CWE-434": "Broken Access Control (BAC) -> File Upload",
    "CWE-601": "Broken Access Control (BAC) -> Open Redirect",
    "CWE-611": "Sensitive Data Exposure -> XML External Entity (XXE)",
    "CWE-200": "Sensitive Data Exposure",
    "CWE-287": "Broken Authentication and Session Management",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-798": "Sensitive Data Exposure -> Hardcoded Credentials",
}
# Fallback mapping by finding class / service keyword.
VRT_BY_CLASS = {
    "xss": VRT_BY_CWE["CWE-79"],
    "sqli": VRT_BY_CWE["CWE-89"],
    "sql_injection": VRT_BY_CWE["CWE-89"],
    "ssti": VRT_BY_CWE["CWE-94"],
    "ssrf": VRT_BY_CWE["CWE-918"],
    "redirect": VRT_BY_CWE["CWE-601"],
    "open_redirect": VRT_BY_CWE["CWE-601"],
    "upload": VRT_BY_CWE["CWE-434"],
    "traversal": VRT_BY_CWE["CWE-22"],
    "xxe": VRT_BY_CWE["CWE-611"],
    "takeover": "Server-Side Request Forgery (SSRF) -> Subdomain Takeover",
}

MARKDOWN_TEMPLATE = """# {{ title }}

**VRT category:** {{ vrt }}
**Severity:** {{ severity }} (CVSS {{ cvss }})
**Affected asset:** `{{ asset }}`
**Status:** {{ status }}
**Generated:** {{ generated }}

## Summary
{{ summary }}

## Description
{{ description }}

## Steps to reproduce
{% for step in steps %}{{ loop.index }}. {{ step }}
{% endfor %}

## Proof of concept
```
{{ poc }}
```

## Evidence
{% if evidence %}{% for ev in evidence %}- `{{ ev.kind }}` {{ ev.filename }} (sha256: {{ ev.sha256 }})
{% endfor %}{% else %}_No evidence attached._
{% endif %}

## Impact
{{ impact }}

## Severity reasoning
{{ severity_reasoning }}

## Remediation
{{ remediation }}
"""

HTML_TEMPLATE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{{ title }}</title>
<style>body{font-family:system-ui,Arial,sans-serif;max-width:52rem;margin:2rem auto;
padding:0 1rem;line-height:1.5}code,pre{background:#f4f4f4;border-radius:4px}
pre{padding:.75rem;overflow:auto}h1{border-bottom:2px solid #eee;padding-bottom:.3rem}
</style></head><body>
<h1>{{ title }}</h1>
<p><strong>VRT category:</strong> {{ vrt }}<br>
<strong>Severity:</strong> {{ severity }} (CVSS {{ cvss }})<br>
<strong>Affected asset:</strong> <code>{{ asset }}</code><br>
<strong>Status:</strong> {{ status }}<br>
<strong>Generated:</strong> {{ generated }}</p>
<h2>Summary</h2><p>{{ summary }}</p>
<h2>Description</h2><p>{{ description }}</p>
<h2>Steps to reproduce</h2><ol>{% for step in steps %}<li>{{ step }}</li>{% endfor %}</ol>
<h2>Proof of concept</h2><pre>{{ poc }}</pre>
<h2>Evidence</h2><ul>{% if evidence %}{% for ev in evidence %}<li><code>{{ ev.kind }}</code>
{{ ev.filename }} (sha256: {{ ev.sha256 }})</li>{% endfor %}{% else %}<li><em>No evidence attached.</em></li>{% endif %}</ul>
<h2>Impact</h2><p>{{ impact }}</p>
<h2>Severity reasoning</h2><p>{{ severity_reasoning }}</p>
<h2>Remediation</h2><p>{{ remediation }}</p>
</body></html>
"""

JSON_TEMPLATE = "__json__"

BUILTIN_TEMPLATES = {
    "bugcrowd": {"md": MARKDOWN_TEMPLATE, "html": HTML_TEMPLATE,
                 "json": JSON_TEMPLATE},
}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def vrt_category(finding: dict) -> str:
    """Resolve a Bugcrowd VRT category for a finding."""
    cwe = (finding.get("cwe") or "").upper()
    if cwe in VRT_BY_CWE:
        return VRT_BY_CWE[cwe]
    cls = (finding.get("class") or finding.get("service") or "").lower()
    for key, value in VRT_BY_CLASS.items():
        if key in cls:
            return value
    return "Uncategorized"


def severity_reasoning(finding: dict) -> str:
    """Human-readable CVSS severity reasoning."""
    score = finding.get("cvss")
    sev = finding.get("severity") or "informational"
    if score is not None:
        return (f"CVSS base score {score} maps to {sev} severity. "
                f"Vector reflects the observed, reproducible impact on "
                f"`{finding.get('target') or finding.get('subdomain')}`.")
    return (f"Severity {sev} derived from CWE/finding class without a numeric "
            f"CVSS score.")


def _steps(finding: dict, evidence: list[dict]) -> list[str]:
    steps = []
    target = finding.get("target") or finding.get("subdomain") or "the target"
    if finding.get("service"):
        steps.append(f"Identify the vulnerable service `{finding['service']}` "
                     f"on {target}.")
    else:
        steps.append(f"Access {target}.")
    if finding.get("http_status"):
        steps.append(f"Send the crafted request; observe HTTP "
                     f"{finding['http_status']}.")
    else:
        steps.append("Send the crafted request and observe the response.")
    if evidence:
        steps.append("Capture the request/response as evidence (attached).")
    steps.append("Confirm the differential against a negative control.")
    return steps


class BugcrowdReportBuilder:
    def __init__(self, db: Database, program_id: int, cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> BugcrowdReportBuilder:
        return cls(db, program_id, cfg or {})

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("report") if isinstance(
            data.get("report"), dict) else {}
        return (nested or {}).get(name, default)

    def _template_body(self, template_name: str, fmt: str) -> str:
        stored = self.db.get_report_template(template_name)
        if stored and stored.get("body"):
            return stored["body"]
        builtin = BUILTIN_TEMPLATES.get(template_name)
        if builtin and fmt in builtin:
            return builtin[fmt]
        if fmt == "json":
            return JSON_TEMPLATE
        if fmt == "html":
            return HTML_TEMPLATE
        return MARKDOWN_TEMPLATE

    def _evidence(self, finding_id: int) -> list[dict]:
        if not self._conf("include_evidence", True):
            return []
        store = EvidenceStore.for_program(self.db, self.program_id, self.cfg)
        rows = store.list(finding_id=finding_id)
        out = []
        for r in rows:
            out.append({"kind": r.get("kind"), "sha256": r.get("sha256"),
                        "filename": Path(r.get("path") or "").name})
        return out

    def _context(self, finding: dict) -> dict:
        finding_id = finding["id"]
        evidence = self._evidence(finding_id)
        asset = finding.get("target") or finding.get("subdomain") or \
            f"finding-{finding_id}"
        poc = finding.get("evidence") or "See attached evidence."
        poc = redact(str(poc))
        summary = (f"{finding.get('title') or finding.get('class') or 'Finding'}"
                   f" affecting {asset}.")
        description = (f"A {finding.get('class') or 'vulnerability'} was "
                       f"identified on {asset}"
                       + (f" (service {finding['service']})"
                          if finding.get("service") else "") + ".")
        impact = (f"An attacker able to reach {asset} could exploit this "
                  f"{finding.get('class') or 'issue'} with {finding.get('severity') or 'informational'} impact.")
        remediation = finding.get("remediation") or \
            "Apply the vendor-recommended fix and re-test."
        return {
            "title": finding.get("title") or f"{finding.get('class') or 'Finding'} on {asset}",
            "vrt": vrt_category(finding) if self._conf("include_vrt", True)
            else "N/A",
            "severity": finding.get("severity") or "informational",
            "cvss": finding.get("cvss") if finding.get("cvss") is not None else "n/a",
            "asset": asset,
            "status": finding.get("status") or "new",
            "generated": _now(),
            "summary": summary,
            "description": description,
            "steps": _steps(finding, evidence),
            "poc": poc,
            "evidence": evidence,
            "impact": impact,
            "severity_reasoning": severity_reasoning(finding),
            "remediation": remediation,
        }

    def generate(self, finding_id: int, fmt: str | None = None,
                 template_name: str | None = None) -> dict:
        finding = self.db.get_finding(int(finding_id))
        if finding is None:
            raise ValueError(f"finding {finding_id} not found")
        fmt = (fmt or self._conf("default_format", "md")).lower()
        if fmt not in ("md", "html", "json"):
            raise ValueError(f"unsupported format: {fmt}")
        template_name = template_name or self._conf("template", "bugcrowd")
        context = self._context(finding)
        body = self._template_body(template_name, fmt)
        if fmt == "json":
            content = json.dumps(context, indent=2, default=str)
        else:
            autoescape = fmt == "html"
            content = Template(body, autoescape=autoescape).render(**context)
        out_dir = Path(str(self._conf("dir", "reports/findings")))
        out_dir.mkdir(parents=True, exist_ok=True)
        ext = {"md": "md", "html": "html", "json": "json"}[fmt]
        path = out_dir / f"finding_{finding_id}_{template_name}.{ext}"
        path.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        report_id = self.db.create_finding_report(
            finding_id, fmt, template_name, str(path), digest)
        self.db.add_history(self.program_id, "finding_report_generated", "cli",
                            {"finding_id": finding_id, "format": fmt,
                             "template": template_name, "sha256": digest})
        return {"id": report_id, "finding_id": finding_id, "format": fmt,
                "template": template_name, "path": str(path), "sha256": digest}

    def list_templates(self) -> list[dict]:
        rows = self.db.list_report_templates()
        names = {r["name"] for r in rows}
        out = list(rows)
        for name in BUILTIN_TEMPLATES:
            if name not in names:
                out.append({"id": None, "name": name, "version": "builtin",
                            "format": "md/html/json", "body": "",
                            "created_at": None})
        return out

    def register_template(self, name: str, body: str, version: str = "1",
                          fmt: str = "md") -> dict:
        tid = self.db.create_report_template(name, body, version, fmt)
        return self.db.get_report_template(name) or {"id": tid, "name": name}


__all__ = [
    "BUILTIN_TEMPLATES",
    "VRT_BY_CWE",
    "BugcrowdReportBuilder",
    "redact",
    "severity_reasoning",
    "vrt_category",
]