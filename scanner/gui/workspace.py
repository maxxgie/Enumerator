"""Workstation module registry and real-data adapters for the GUI.

Every workspace is a thin, read-only projection of existing database records.
The module metadata tells the SPA which controls and sub-tabs to render; the
loader returns only rows that exist in the platform database.
"""

from __future__ import annotations

import json

from ..core.config import Config

EMPTY = "No data collected. Run module to collect intelligence."


def _module(module_id: str, label: str, group: str, description: str,
            start: dict | None = None, options: dict | None = None) -> dict:
    return {
        "id": module_id,
        "label": label,
        "group": group,
        "description": description,
        "start": start,
        "options": options or {},
        "controls": ["start", "stop", "pause", "resume", "refresh", "export",
                     "clear", "history"] if start else
                    ["refresh", "export", "clear", "history"],
    }


MODULES: list[dict] = [
    _module("dashboard", "Dashboard", "Overview", "Live program posture and queue state."),
    _module("pipeline", "Pipeline", "Overview",
            "End-to-end bug-finding workflow: discover, map, detect, correlate, score, report.",
            {"kind": "pipeline", "stages": ["recon", "parameters", "intelligence", "security", "active-confirm"],
             "label": "Run Full Pipeline"}),
    _module("target", "Target", "Engagement", "Program, scope rules and target inventory.",
            {"kind": "workflow", "modules": ["recon"], "label": "Run Recon"}),
    _module("recon", "Recon", "Collection", "Passive and active reconnaissance results.",
            {"kind": "workflow", "modules": ["recon"], "label": "Run Recon"}),
    _module("attack-surface", "Attack Surface", "Correlation", "Domains, subdomains, applications, APIs and risk.",
            {"kind": "workflow", "modules": ["intelligence"], "label": "Run Correlation"}),
    _module("discovery", "Discovery", "Collection", "Subdomain and asset discovery results.",
            {"kind": "workflow", "modules": ["recon"], "label": "Run Discovery"}),
    _module("dns", "DNS", "Collection", "DNS records and certificate intelligence.",
            {"kind": "dns", "label": "Run DNS Collection"}),
    _module("network", "Network", "Infrastructure", "Ports, services and network exposures.",
            {"kind": "workflow", "modules": ["network"], "label": "Run Network"}),
    _module("crawler", "Web Crawler", "Application", "Crawl jobs, URLs, endpoints and forms.",
            {"kind": "crawler", "label": "Start Crawl"}),
    _module("technologies", "Technologies", "Collection", "Detected technology stacks.",
            {"kind": "workflow", "modules": ["web"], "label": "Run Web"}),
_module("api", "APIs", "Application", "API specs, REST/GraphQL endpoints, and test evidence.",
             {"kind": "workflow", "modules": ["crawl"], "label": "Run Crawl"}),
    _module("javascript", "JavaScript", "Application", "JavaScript files and extracted secrets.",
            {"kind": "workflow", "modules": ["crawl"], "label": "Run Crawl"}),
    _module("parameters", "Parameters", "Application", "Parameters discovered in URLs and forms.",
            {"kind": "workflow", "modules": ["crawl"], "label": "Run Crawl"}),
    _module("graphql", "GraphQL", "Application", "GraphQL endpoint candidates from stored APIs.",
            {"kind": "workflow", "modules": ["crawl"], "label": "Run Crawl"}),
    _module("cloud", "Cloud", "Infrastructure", "Cloud and CDN assets from network records.",
            {"kind": "workflow", "modules": ["network"], "label": "Run Network"}),
    _module("mobile", "Mobile Security", "Application",
            "Android APK analysis: components, permissions, certificates, SDKs, "
            "endpoints, deep links and mobile findings.",
            {"kind": "workflow", "modules": ["mobile"], "label": "Run Mobile Analysis"},
            options={"mobile_apk_paths": {"type": "textarea",
                     "label": "APK paths (one per line)", "placeholder": "C:\\path\\app.apk"},
                     "mobile_verify_hosts": {"type": "boolean",
                     "label": "Verify deep-link domains (assetlinks/AASA, network)"},
                     "mobile_pull_packages": {"type": "textarea",
                     "label": "Android packages to pull via ADB first (one per line)"},
                     "mobile_adb_serial": {"type": "text",
                     "label": "ADB serial (blank = default device)"},
                     "mobile_pull_dir": {"type": "text",
                     "label": "ADB pull output directory (blank = temp)"}}),
    _module("storage", "Storage", "Infrastructure", "Storage-related exposures and assets.",
            {"kind": "workflow", "modules": ["network"], "label": "Run Network"}),
    _module("email", "Email Intelligence", "Collection", "Mail routing, authentication and metadata.",
            {"kind": "workflow", "modules": ["email"], "label": "Run Email"}),
    _module("metadata", "Domain Metadata", "Collection",
            "Registrar, WHOIS and ASN metadata for collected domains.",
            {"kind": "workflow", "modules": ["email"], "label": "Run Email"}),
    _module("fingerprints", "Fingerprints", "Collection",
            "Service and favicon fingerprint matches."),
    _module("historical", "Historical Data", "Application", "First/last seen web URLs and changes.",
            {"kind": "workflow", "modules": ["crawl"], "label": "Run Crawl"}),
    _module("security", "Security Checks", "Security", "Security check runs, evidence and findings.",
            {"kind": "workflow", "modules": ["security"], "label": "Run All Checks"}),
    _module("active-confirm", "Active Confirmation", "Security",
            "Actively confirm injection candidates with real payloads, differential and OOB markers.",
            {"kind": "workflow", "modules": ["active_confirm"], "label": "Run Active Confirmation"}),
    _module("auth", "Authentication", "Security", "Authentication check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["auth"],
             "label": "Run Auth Check"}),
    _module("authz", "Authorization", "Security", "Authorization check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["authz"],
             "label": "Run Authz Check"}),
    _module("misconfig", "Misconfiguration", "Security", "Misconfiguration check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["misconfig"],
             "label": "Run Misconfig Check"}),
    _module("disclosure", "Information Disclosure", "Security", "Information disclosure check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["disclosure"],
             "label": "Run Disclosure Check"}),
    _module("headers", "Headers", "Security", "Security header check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["headers"],
             "label": "Run Headers Check"}),
    _module("tls", "TLS", "Security", "TLS configuration check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["tls"],
             "label": "Run TLS Check"}),
    _module("csp", "CSP", "Security", "Content Security Policy check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["csp"],
             "label": "Run CSP Check"}),
    _module("cors", "CORS", "Security", "Cross-origin resource sharing check results.",
            {"kind": "workflow", "modules": ["security"], "checks": ["cors"],
             "label": "Run CORS Check"}),
    _module("library-cve", "Vulnerable Libraries", "Security",
            "Known-CVE mapping for detected JavaScript libraries.",
            {"kind": "workflow", "modules": ["security"], "checks": ["library-cve"],
             "label": "Run Library CVE Check"}),
    _module("hostheader", "Host Header", "Security",
            "Host / X-Forwarded-Host injection check.",
            {"kind": "workflow", "modules": ["security"], "checks": ["hostheader"],
             "label": "Run Host Header Check"}),
    _module("crlf", "CRLF Injection", "Security",
            "CRLF / HTTP header injection check.",
            {"kind": "workflow", "modules": ["security"], "checks": ["crlf"],
             "label": "Run CRLF Check"}),
    _module("cache-deception", "Cache Deception", "Security",
            "Web cache deception exposure check.",
            {"kind": "workflow", "modules": ["security"], "checks": ["cache-deception"],
             "label": "Run Cache Deception Check"}),
    _module("graphql-depth", "GraphQL Depth", "Security",
            "GraphQL introspection and field-suggestion leak check.",
            {"kind": "workflow", "modules": ["security"], "checks": ["graphql-depth"],
             "label": "Run GraphQL Check"}),
    _module("idor-scale", "IDOR Readiness", "Security",
            "Two-identity IDOR/BOLA readiness over stored auth profiles.",
            {"kind": "workflow", "modules": ["security"], "checks": ["idor-scale"],
             "label": "Run IDOR Readiness Check"}),
    _module("race", "Race Conditions", "Security",
            "Concurrency race probe (opt-in: ENUMERATOR_ENABLE_RACE=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["race"],
             "label": "Run Race Check"}),
    _module("smuggling", "Request Smuggling", "Security",
            "CL.TE request smuggling probe (opt-in: ENUMERATOR_ENABLE_SMUGGLING=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["smuggling"],
             "label": "Run Smuggling Check"}),
    _module("websocket", "WebSocket CSWSH", "Security",
            "WebSocket cross-origin handshake probe (opt-in: ENUMERATOR_ENABLE_WEBSOCKET=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["websocket"],
             "label": "Run WebSocket Check"}),
    _module("upload-xss", "Upload Stored XSS", "Security",
            "Discovered-endpoint upload probes: stored SVG/HTML XSS and "
            "dangerous-extension acceptance. GUI runs enable the probe "
            "explicitly; full scans need ENUMERATOR_ENABLE_UPLOAD_XSS=1.",
            {"kind": "workflow", "modules": ["security"], "checks": ["upload-xss"],
             "label": "Run Upload XSS Check"}),
    _module("openapi-ingest", "OpenAPI Ingestion", "Security",
            "Ingest OpenAPI/Swagger specs into API + parameter intel.",
            {"kind": "workflow", "modules": ["security"], "checks": ["openapi-ingest"],
             "label": "Run OpenAPI Ingestion"}),
    _module("content-discovery", "Content Discovery", "Security",
            "Backup/source file probing with a 404 baseline.",
            {"kind": "workflow", "modules": ["security"], "checks": ["content-discovery"],
             "label": "Run Content Discovery"}),
    _module("cms-pack", "CMS / Framework Pack", "Security",
            "CMS and framework exposure probes (wp-json, actuator, jenkins, grafana).",
            {"kind": "workflow", "modules": ["security"], "checks": ["cms-pack"],
             "label": "Run CMS Pack"}),
    _module("pii-sweep", "PII Sweep", "Security",
            "Offline sweep of crawled content for PII and secrets.",
            {"kind": "workflow", "modules": ["security"], "checks": ["pii-sweep"],
             "label": "Run PII Sweep"}),
    _module("takeover-enrich", "Takeover Enrichment", "Security",
            "Dangling-CNAME enrichment from DNS + certificate SANs.",
            {"kind": "workflow", "modules": ["security"], "checks": ["takeover-enrich"],
             "label": "Run Takeover Enrichment"}),
    _module("jwt-attacks", "JWT Attacks", "Security",
            "Offline JWT weak-HMAC cracking and untrusted header checks.",
            {"kind": "workflow", "modules": ["security"], "checks": ["jwt-attacks"],
             "label": "Run JWT Attacks"}),
    _module("ssrf-depth", "SSRF Depth", "Security",
            "Cloud-metadata SSRF canary probes (opt-in: ENUMERATOR_ENABLE_SSRF_DEPTH=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["ssrf-depth"],
             "label": "Run SSRF Depth"}),
    _module("dns-deep", "DNS Deep (AXFR)", "Security",
            "DNS zone-transfer attempt (opt-in: ENUMERATOR_ENABLE_DNS_DEEP=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["dns-deep"],
             "label": "Run DNS Deep"}),
    _module("storage-probe", "Storage Exposure", "Security",
            "Public cloud-bucket probing (opt-in: ENUMERATOR_ENABLE_STORAGE_PROBE=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["storage-probe"],
             "label": "Run Storage Probe"}),
    _module("biz-logic", "Business Logic", "Security",
            "Price/quantity/coupon tampering probes (opt-in: ENUMERATOR_ENABLE_BIZ_LOGIC=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["biz-logic"],
             "label": "Run Business Logic"}),
    _module("deep-assessment", "Deep Assessment", "Security",
            "Trust-boundary and application-flow reasoning over stored "
            "endpoint profiles: client-unverified control values, opaque "
            "client state, canonicalisation hazards and inferred "
            "workflow-skip candidates. Offline; sends no requests.",
            {"kind": "workflow", "modules": ["deep_assessment"],
             "label": "Run Deep Assessment"}),
    _module("source-assessment", "Source Assessment", "Security",
            "Static source-code analysis: user-input taint flow to "
            "SQL/command/file/redirect/XSS/SSRF sinks, correlated to "
            "observed endpoints as planner hypotheses. Offline; set "
            "source_path in the run config or use the Intelligence "
            "Source Assessment tab with a server-local path.",
            {"kind": "workflow", "modules": ["source_assessment"],
             "label": "Run Source Assessment"}),
    _module("takeover-verify", "Takeover Verify", "Security",
            "Probes dangling CNAMEs for claimable services (opt-in: ENUMERATOR_ENABLE_TAKEOVER_VERIFY=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["takeover-verify"],
             "label": "Run Takeover Verify"}),
    _module("dns-email", "Email Auth Depth", "Security",
            "Scores missing/weak SPF, DMARC and DKIM records (opt-in: ENUMERATOR_ENABLE_DNS_EMAIL=1).",
            {"kind": "workflow", "modules": ["security"], "checks": ["dns-email"],
             "label": "Run DNS Email Depth"}),
    _module("takeover", "Takeover", "Security", "Takeover candidates and confirmed findings.",
            {"kind": "workflow", "modules": ["takeover"], "label": "Run Takeover"}),
    _module("attack-paths", "Attack Paths", "Correlation", "Relationship graph from stored assets.",
            {"kind": "workflow", "modules": ["intelligence"], "label": "Run Correlation"}),
    _module("findings", "Findings", "Management", "Vulnerability and workflow findings."),
    _module("evidence", "Evidence", "Management", "Central evidence repository."),
    _module("reports", "Reports", "Management", "Generated reports and export formats.",
            {"kind": "report", "label": "Generate Report"}),
    _module("timeline", "Timeline", "Management", "Asset and scan timeline."),
    _module("assets", "Assets", "Correlation", "Asset inventory and relationships.",
            {"kind": "workflow", "modules": ["intelligence"], "label": "Run Correlation"}),
    _module("workers", "Workers", "Operations", "Worker nodes and queue tasks."),
    _module("tasks", "Tasks", "Operations", "Queued tasks and dispatched jobs."),
    _module("workflows", "Workflows", "Automation", "Workflow modules and their last run state.",
            {"kind": "workflow", "label": "Run Workflow"}),
    _module("integrations", "Integrations", "System", "Slack, Jira, GitHub and webhook delivery status."),
    _module("contracts", "Module Contracts", "System",
            "Registered module contracts, health, shared knowledge and platform events."),
    _module("settings", "Settings", "Operations", "Runtime configuration and RBAC."),
]

MODULE_BY_ID = {m["id"]: m for m in MODULES}


def _limit(value: int | None, default: int = 500) -> int:
    try:
        return max(1, min(int(value or default), 5000))
    except (TypeError, ValueError):
        return default


_SEV_SCORES = {"critical": 90.0, "high": 75.0, "medium": 50.0, "low": 25.0, "info": 5.0, "informational": 5.0}

def _sev_score(severity) -> float:
    return _SEV_SCORES.get(str(severity or "").lower(), 0.0)

def _as_float(value, default: float = 0.0) -> float:
    """Best-effort float cast that never raises on bad DB values."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _program_rows(db, pid: int | None, name: str, *args, **kwargs) -> list[dict]:
    if not pid:
        return []
    method = getattr(db, name)
    return method(pid, *args, **kwargs)


def _scope_match(row: dict, scope: str) -> bool:
    if not scope:
        return True
    needle = scope.lower().strip().rstrip(".")
    for key in ("value", "asset_value", "host", "domain", "url", "asset",
                "path", "name", "package_name", "ip", "source",
                "source_kind", "check_name", "title", "service",
                "technology"):
        candidate = str(row.get(key, "")).lower()
        if candidate and (needle in candidate or candidate.endswith("." + needle)):
            return True
    return False


def _filter(rows: list[dict], scope: str | None) -> list[dict]:
    return [r for r in rows if _scope_match(r, scope or "")]


def _result(columns: list[list[str]], rows: list[dict], empty: str = EMPTY) -> dict:
    return {"columns": columns, "rows": rows, "empty": empty}


def _subtab(tab_id: str, label: str, columns: list[list[str]], rows: list[dict],
            empty: str = EMPTY) -> dict:
    return {"id": tab_id, "label": label,
            "result": _result(columns, rows, empty)}


def _root(db, pid: int | None) -> str:
    rows = db.list_targets(int(pid), "domain", limit=1) if pid else []
    if rows:
        return rows[0]["value"]
    # Recon only persists subdomain-type targets, so a brand-new program may have
    # no domain target yet. Fall back to its first in-scope allow domain so the
    # UI's Target field agrees with what a run would actually scan.
    if pid:
        try:
            rules = db.list_scope_rules(int(pid))
        except Exception:
            rules = []
        for rule in rules or []:
            if not isinstance(rule, dict):
                continue
            kind = str(rule.get("kind") or "allow").lower()
            ttype = str(rule.get("target_type") or "domain").lower()
            value = str(rule.get("value") or "").strip().lower().rstrip(".")
            if kind == "allow" and ttype in ("domain", "") and value:
                return value.removeprefix("*.")
    return ""


def _config(db, pid: int | None, cfg: Config | dict | None, scope: str | None) -> dict:
    data = cfg.model_dump() if isinstance(cfg, Config) else (cfg or {})
    settings = data.get("settings", {}) or {}
    rules = db.list_scope_rules(int(pid)) if pid else []
    return {
        "target": _root(db, pid),
        "scope": scope or "",
        "scope_rules": rules,
        "depth": settings.get("crawl_depth", settings.get("depth", 3)),
        "timeout": settings.get("crawl_timeout", settings.get("network_timeout", 10)),
        "concurrency": settings.get("crawl_concurrency", settings.get("concurrency", 10)),
        "options": settings,
    }


def _tasks(db, module_id: str) -> list[dict]:
    rows = db.list_tasks(limit=300)
    matched = []
    for row in rows:
        try:
            payload = json.loads(row.get("payload") or "{}")
        except (TypeError, ValueError):
            payload = {}
        if payload.get("module") == module_id or str(row.get("name", "")).endswith(module_id):
            matched.append(row)
    return matched


def _status(db, module_id: str) -> dict:
    tasks = _tasks(db, module_id)  # id desc: newest run first
    active = next((t for t in tasks if t.get("status") in ("queued", "running", "paused")), None)
    done = [t for t in tasks if t.get("status") == "done"]
    queued = [t for t in tasks if t.get("status") == "queued"]
    position = queued.index(active) + 1 if active in queued else None
    latest = tasks[0] if tasks else None
    # Progress reflects the *current* run (one task per run), not the share of
    # all historical tasks. Using done/total made the percentage fall on every
    # rerun (a new task grew the denominator); anchor on the newest task so a
    # rerun restarts at 0 and climbs to 100 instead of decreasing.
    if latest is None:
        progress = 0.0
    elif latest.get("status") in ("done", "failed", "cancelled"):
        progress = 100.0
    elif latest.get("status") == "running":
        progress = 50.0
    else:  # queued / paused
        progress = 5.0
    return {
        "state": active.get("status") if active else ("idle" if not tasks else tasks[0].get("status")),
        "progress": progress,
        "jobs_running": sum(1 for t in tasks if t.get("status") == "running"),
        "queue_position": position,
        "errors": next((t.get("error") for t in tasks if t.get("error")), ""),
        "completion_time": done[0].get("updated_at") if done else None,
        "task_id": active.get("id") if active else None,
        "tasks": tasks[:20],
    }


def _evidence(db, pid: int | None) -> list[dict]:
    rows: list[dict] = []
    for item in db.list_security_evidence(limit=500, program_id=pid):
        rows.append({"kind": "security", "asset": item.get("asset", ""),
                     "detail": item.get("description", ""),
                     "source": item.get("source", "security"),
                     "created_at": item.get("created_at", ""),
                     "raw": item.get("raw_data", "")[:2000]})
    for finding in db.list_findings(limit=1000, program_id=pid):
        rows.append({"kind": "finding", "asset": finding.get("subdomain", ""),
                         "detail": finding.get("evidence", "")[:2000],
                         "source": "finding", "created_at": finding.get("created_at", ""),
                         "raw": finding.get("evidence", "")[:2000]})
    for target in _program_rows(db, pid, "list_targets", limit=200):
        for cert in db.list_certs(target["value"], limit=50):
            rows.append({"kind": "certificate", "asset": target["value"],
                         "detail": cert.get("subject", ""),
                         "source": "tls", "created_at": cert.get("observed_at", ""),
                         "raw": json.dumps(cert, default=str)[:2000]})
    return rows[:1000]


_HISTORY_TOKENS: dict[str, set[str]] = {
    "recon": {"recon", "discovery", "subdomain", "dns", "cert", "crtsh",
              "passive", "active", "wordlist", "permutation", "vhost"},
    "discovery": {"recon", "discovery", "subdomain", "dns", "cert", "crtsh",
                  "passive", "active", "wordlist", "permutation", "vhost"},
    "target": {"target", "scope", "program", "asset", "rule"},
    "intelligence": {"intel", "intelligence", "tech", "technology", "enrich"},
    "security": {"security", "finding", "vuln", "check", "detect"},
    "detection": {"security", "finding", "vuln", "check", "detect"},
    "reports": {"report", "export"},
    "pipeline": {"recon", "security", "report", "workflow", "pipeline", "stage"},
    "validate": {"validate", "validation", "verify"},
    "claims": {"claim", "lifecycle"},
    "evidence": {"evidence", "finding", "security"},
}


def _history(db, pid: int | None, module_id: str = "") -> list[dict]:
    rows = _program_rows(db, pid, "list_timeline", limit=500)
    if module_id in ("", "dashboard", "pipeline"):
        return rows[:200]
    tokens = _HISTORY_TOKENS.get(module_id)
    if not tokens:
        # No mapping: show only events explicitly tagged with this module.
        tokens = {module_id}
    mid = module_id.lower()

    def _match(row: dict) -> bool:
        source = str(row.get("source") or "").lower()
        event = str(row.get("event") or "").lower()
        if source == mid or mid in source or mid in event:
            return True
        return any(tok in source or tok in event for tok in tokens)

    return [r for r in rows if _match(r)][:200]


def _base(module_id: str, db, pid, cfg, scope: str | None) -> dict:
    spec = MODULE_BY_ID[module_id]
    return {
        "id": module_id,
        "label": spec["label"],
        "group": spec["group"],
        "description": spec["description"],
        "controls": spec["controls"],
        "start": spec["start"],
        "config": _config(db, pid, cfg, scope),
        "status": _status(db, module_id),
        "subtabs": [],
        "cards": [],
        "charts": [],
        "evidence": [],
        "history": _history(db, pid, module_id),
        "empty": EMPTY,
    }


def _security_rows(db, pid: int | None, check: str | None = None) -> tuple[list[dict], list[dict]]:
    evidence = db.list_security_evidence(limit=1000, program_id=pid)
    findings = db.list_security_findings(limit=1000, program_id=pid)
    # Findings link to a check run (and optionally evidence); surface the
    # engine/check name so nuclei and other new engines are identifiable and
    # searchable in the GUI table.
    try:
        run_checks = {r.get("id"): r.get("check_name") for r in
                      db.list_security_runs(pid, limit=1000)}
    except Exception:
        run_checks = {}
    evidence_checks = {e.get("id"): e.get("check_name") for e in evidence}
    for finding in findings:
        source = (run_checks.get(finding.get("run_id"))
                  or evidence_checks.get(finding.get("evidence_id"))
                  or finding.get("source") or "security")
        finding["check_name"] = source
        finding["source"] = source
    if check:
        evidence = [e for e in evidence if e.get("check_name") == check]
        try:
            run_ids = {r["id"] for r in db.list_security_runs(
                pid, None, check, limit=1000)}
        except Exception:
            run_ids = set()
        findings = [f for f in findings if f.get("run_id") in run_ids
                    or check in str(f.get("title", "")).lower()
                    or check in str(f.get("description", "")).lower()]
    return evidence, findings


def _upload_probe_rows(evidence: list[dict]) -> list[dict]:
    """Flatten upload-xss evidence parsed_data into display rows."""
    rows: list[dict] = []
    for e in evidence or []:
        parsed = e.get("parsed_data") or {}
        if not isinstance(parsed, dict) or "probe_id" not in parsed:
            continue
        rows.append({
            "id": e.get("id"), "probe_id": parsed.get("probe_id", ""),
            "kind": parsed.get("kind", ""),
            "endpoint": parsed.get("endpoint") or e.get("url", ""),
            "field": parsed.get("field", ""), "source": parsed.get("source", ""),
            "filename": parsed.get("filename", ""),
            "status": parsed.get("status", 0),
            "accepted": bool(parsed.get("accepted")),
            "rejected": bool(parsed.get("rejected")),
            "fetch_url": parsed.get("fetch_url", ""),
            "fetch_content_type": parsed.get("fetch_content_type", ""),
            "fetch_active": bool(parsed.get("fetch_active")),
            "marker_in_fetch": bool(parsed.get("marker_in_fetch")),
            "created_at": e.get("created_at", "")})
    return rows


def _upload_endpoint_rows(evidence: list[dict]) -> list[dict]:
    """Aggregate upload-xss probe rows per endpoint+field."""
    agg: dict[tuple[str, str], dict] = {}
    for row in _upload_probe_rows(evidence):
        key = (row["endpoint"], row["field"])
        entry = agg.setdefault(key, {
            "endpoint": row["endpoint"], "field": row["field"],
            "source": row["source"], "probes": 0, "accepted": False,
            "active_served": False, "dangerous_accepted": []})
        entry["probes"] += 1
        entry["accepted"] = entry["accepted"] or row["accepted"]
        entry["active_served"] = entry["active_served"] or row["fetch_active"]
        if row["kind"] == "dangerous" and row["accepted"]:
            entry["dangerous_accepted"].append(row["probe_id"])
    out: list[dict] = []
    for entry in agg.values():
        out.append({**entry,
                    "dangerous_accepted": ", ".join(
                        sorted(set(entry["dangerous_accepted"])))})
    return out


def _program_subdomains(db, pid: int | None, limit: int = 5000) -> list[dict]:
    """Subdomain rows scoped to one program.

    Unified asset model: subdomains are stored as targets of type "subdomain"
    in the Target table (written by the recon pipeline).  This replaces the
    legacy Subdomain table, which required a domain_id foreign key and was
    only populated by the CLI scanner.

    A row belongs to the program when its host is a program target or sits
    under a program target/scope value.  A program with no targets and no
    allow-domain scope rules owns no subdomains: return [] rather than
    leaking other programs' rows into its views.
    """
    if not pid:
        # No program filter: return all subdomain-type targets.
        return [
            _target_to_subdomain(t)
            for t in db.list_targets(limit=limit)
            if str(t.get("type") or "").lower() == "subdomain"
        ]

    values = [str(t.get("value") or "").strip().lower().rstrip(".")
              for t in _program_rows(db, pid, "list_targets", limit=5000)]
    values = [v for v in values if v]
    if not values:
        try:
            values = [str(r.get("value") or "").strip().lower().rstrip(".")
                      for r in db.list_scope_rules(int(pid))
                      if r.get("target_type") == "domain"
                      and (r.get("kind") or "allow") == "allow"]
        except Exception:
            values = []
    values = [v for v in values if v]
    if not values:
        return []

    def _belongs(host: object) -> bool:
        h = str(host or "").strip().lower().rstrip(".")
        return any(h == v or h.endswith("." + v) for v in values)

    result = []
    for t in _program_rows(db, pid, "list_targets", limit=limit):
        if str(t.get("type") or "").lower() != "subdomain":
            continue
        if not _belongs(t.get("value")):
            continue
        result.append(_target_to_subdomain(t))
    return result


def _target_to_subdomain(t: dict) -> dict:
    """Convert a Target row (type=subdomain) to Subdomain-shaped dict."""
    return {
        "id": t.get("id"),
        "host": t.get("value"),
        "service": t.get("service") or t.get("criticality") or "",
        "status": t.get("status") or "discovered",
        "severity": t.get("severity") or "informational",
        "provider": t.get("source") or "",
        "first_seen": t.get("first_seen") or t.get("created_at"),
        "last_seen": t.get("last_seen") or t.get("updated_at"),
    }


def load(db, pid: int | None, cfg: Config | dict | None, module_id: str,
         scope: str | None = None) -> dict:
    if module_id not in MODULE_BY_ID:
        raise KeyError(module_id)
    out = _base(module_id, db, pid, cfg, scope)
    s = scope or ""

    if module_id == "contracts":
        from ..platform.contracts import ensure_builtins
        from ..platform.contracts.events import DEFAULT_BUS as _platform_bus

        registry = ensure_builtins(db)
        health = registry.health(db)
        module_rows = []
        for contract in registry.list():
            info = health.get(contract.name, {})
            module_rows.append({
                "name": contract.name,
                "version": contract.version,
                "category": contract.category,
                "purpose": contract.purpose,
                "capabilities": ", ".join(contract.capabilities),
                "status": info.get("status", "available"),
                "reachable": info.get("reachable", True),
                "unreachable_reasons": "; ".join(
                    info.get("unreachable_reasons") or []),
                "last_run": info.get("last_run") or "",
                "executions": info.get("executions", 0),
                "errors": info.get("errors", 0),
            })
        intel_rows: list[dict] = []
        if pid is not None:
            try:
                intel_rows = _filter(db.list_intel(pid, limit=500), s)
            except Exception:
                intel_rows = []
        events = _platform_bus.recent(limit=500)
        out["cards"] = [
            {"label": "Registered Modules", "value": len(module_rows)},
            {"label": "Knowledge Records", "value": len(intel_rows)},
            {"label": "Platform Events", "value": len(events)},
            {"label": "Degraded Modules",
             "value": sum(1 for r in module_rows
                          if r["status"] == "degraded")},
        ]
        out["subtabs"] = [
            _subtab("modules", "Module Contracts",
                    [["name", "Name"], ["version", "Version"],
                     ["category", "Category"], ["purpose", "Purpose"],
                     ["capabilities", "Capabilities"], ["status", "Status"],
                     ["last_run", "Last Run"], ["executions", "Executions"],
                     ["errors", "Errors"]],
                    module_rows),
            _subtab("knowledge", "Knowledge",
                    [["kind", "Kind"], ["asset_value", "Asset"],
                     ["source", "Source"], ["confidence", "Confidence"]],
                    intel_rows),
            _subtab("events", "Events",
                    [["created_at", "When"], ["kind", "Event"],
                     ["source_module", "Source"], ["asset", "Asset"],
                     ["program_id", "Program"]],
                    events),
        ]
        return out

    if module_id == "dashboard":
        dict(db.stats())
        findings = _filter(db.list_findings(limit=5000, program_id=pid), s)
        task_stats = db.task_stats()
        job_stats = db.job_stats()
        out["cards"] = [
            {"label": "Assets", "value": len(_filter(_program_rows(db, pid, "list_targets", limit=5000), s))},
            {"label": "Findings", "value": len(findings)},
            {"label": "Open", "value": sum(1 for f in findings if f.get("status") not in ("resolved", "closed", "false_positive"))},
            # Unified queue backlog: the worker drains both the Task queue and
            # the Job queue, so the card and the Workers screen agree.
            {"label": "Queued", "value": int(task_stats.get("queued", 0))
             + int(job_stats.get("queued", 0))},
            {"label": "Workers", "value": len(db.list_workers())},
        ]
        # Severity breakdown cards for the status bar tooltip.
        for _sev in ("critical", "high", "medium", "low", "info"):
            _match = (_sev, "informational") if _sev == "info" else (_sev,)
            out["cards"].append({"label": _sev,
                                 "value": sum(1 for f in findings
                                              if str(f.get("severity") or "").lower() in _match)})
        # Recon intelligence cards: count results by engine ecosystem kind.
        try:
            recon_results = db.list_recon_results(pid, limit=5000, offset=0) or []
            source_kinds = {
                s["id"]: s.get("kind") for s in
                (db.list_recon_sources(pid) or [])
            }
            kind_counts: dict[str, int] = {}
            for r in recon_results:
                k = source_kinds.get(r.get("source_id"), "unknown")
                kind_counts[k] = kind_counts.get(k, 0) + 1
            if kind_counts.get("subfinder"):
                out["cards"].append({"label": "Subdomains", "value": kind_counts["subfinder"]})
            if kind_counts.get("dnsx"):
                out["cards"].append({"label": "DNS Records", "value": kind_counts["dnsx"]})
            if kind_counts.get("httpx"):
                out["cards"].append({"label": "Live Hosts", "value": kind_counts["httpx"]})
            if kind_counts.get("cloud"):
                out["cards"].append({"label": "Cloud/CDN", "value": kind_counts["cloud"]})
            if kind_counts.get("tls_sni"):
                out["cards"].append({"label": "TLS Hosts", "value": kind_counts["tls_sni"]})
            if kind_counts.get("asn"):
                out["cards"].append({"label": "ASN Mapping", "value": kind_counts["asn"]})
            if kind_counts.get("ports"):
                out["cards"].append({"label": "Open Ports", "value": kind_counts["ports"]})
        except Exception:
            pass
        out["subtabs"] = [
            _subtab("findings", "Latest Findings",
                    [["subdomain", "Asset"], ["severity", "Severity"], ["status", "Status"]],
                    findings[:20]),
            _subtab("tasks", "Queue",
                    [["id", "ID"], ["name", "Task"], ["status", "Status"], ["queue", "Queue"]],
                    db.list_tasks(limit=20)),
        ]
        return out

    if module_id == "pipeline":
        findings = db.list_findings(limit=5000, program_id=pid) if pid else []
        targets = _program_rows(db, pid, "list_targets", limit=5000)
        reports = db.list_reports(limit=50, program_id=pid) if pid else []
        # Every stage's record count comes from real stored data; stages with no
        # dedicated store yet fall back to the closest available signal.
        def _count(fn, *a, **kw) -> int:
            try:
                return len(fn(*a, **kw) or [])
            except Exception:
                return 0
        map_count = len(_filter(
            _program_rows(db, pid, "list_technology_stacks", limit=5000), s)) + \
            len(_filter(_program_rows(db, pid, "list_api_endpoints", limit=5000), s)) + \
            len(_filter(_program_rows(db, pid, "list_web_parameters", limit=5000), s))
        evidence_count = len(_filter([
            {"asset": e.get("asset", "")}
            for e in (db.list_security_evidence(limit=5000, program_id=pid)
                      if pid else [])
        ], s))
        candidates = (_count(db.list_vuln_candidates, pid, None, None, 5000)
                      if pid else 0)
        validations = (_count(db.list_validations, pid)
                       if pid else 0)
        stages = [
            ("discover", "Discover Assets", "recon", "workflow", len(targets)),
            ("map", "Map Tech / APIs / Params", "intelligence", "workflow", map_count),
            ("detect", "Detect Weaknesses", "security", "workflow", len(findings)),
            ("correlate", "Correlate Evidence", "intelligence", "workflow", evidence_count),
            ("confirm", "Active Exploit Confirmation", "active-confirm", "workflow", candidates),
            ("score", "Confidence Scoring", "security", "workflow", len(findings)),
            ("report", "Professional Report", "reports", "report", len(reports)),
            ("lifecycle", "Vulnerability Lifecycle", "claims", "manual", len(findings)),
            ("verify", "Verify Before Reporting", "validate", "manual", validations),
        ]
        rows = [{"stage": s[0], "capability": s[1], "module": s[2], "mode": s[3],
                 "records": s[4]} for s in stages]
        out["cards"] = [
            {"label": "Stages", "value": len(stages)},
            {"label": "Targets", "value": len(targets)},
            {"label": "Findings", "value": len(findings)},
            {"label": "Reports", "value": len(reports)},
        ]
        out["subtabs"] = [
            _subtab("stages", "Pipeline Stages",
                    [["stage", "Stage"], ["capability", "Capability"],
                     ["module", "Module"], ["mode", "Mode"], ["records", "Records"]],
                    rows),
        ]
        return out

    if module_id == "target":
        programs = db.list_programs()
        targets = _filter(_program_rows(db, pid, "list_targets", limit=5000), s)
        rules = db.list_scope_rules(int(pid)) if pid else []
        out["cards"] = [
            {"label": "Programs", "value": len(programs)},
            {"label": "Targets", "value": len(targets)},
            {"label": "Scope Rules", "value": len(rules)},
        ]
        out["subtabs"] = [
            _subtab("programs", "Programs",
                    [["id", "ID"], ["name", "Program"], ["status", "Status"]], programs),
            _subtab("targets", "Targets",
                    [["id", "ID"], ["value", "Target"], ["type", "Type"], ["criticality", "Criticality"]], targets),
            _subtab("scope", "Scope Rules",
                    [["id", "ID"], ["kind", "Type"], ["target_type", "Target Type"],
                     ["value", "Value"]], rules),
        ]
        return out

    if module_id == "discovery":
        subs = _filter(_program_subdomains(db, pid), s)
        # Discovered assets are targets beyond the seed domains (recon
        # upserts subdomain/ip/url targets as it finds them). The raw
        # per-source results inventory lives on the Recon module; this
        # module keeps only the subdomain table and the promoted assets.
        targets = _filter(
            [t for t in _program_rows(db, pid, "list_targets", limit=2000)
             if t.get("type") != "domain"], s)
        out["subtabs"] = [
            _subtab("subdomains", "Subdomains",
                    [["host", "Host"], ["service", "Service"], ["status", "Status"], ["last_seen", "Last Seen"]], subs),
            _subtab("assets", "Discovered Assets",
                    [["value", "Asset"], ["type", "Type"], ["criticality", "Criticality"]], targets),
        ]
        return out

    if module_id == "attack-surface":
        targets = _filter(_program_rows(db, pid, "list_targets", limit=5000), s)
        subs = _filter(_program_subdomains(db, pid), s)
        apps = _filter(_program_rows(db, pid, "list_applications", limit=2000), s)
        apis = _filter(_program_rows(db, pid, "list_api_endpoints", limit=3000), s)
        tech = _filter(_program_rows(db, pid, "list_technology_stacks", limit=3000), s)
        raw_relations = _filter(_program_rows(db, pid, "list_relations", limit=3000), s)
        relations = [{**r, "source": r.get("src_value") or r.get("source"),
                      "target": r.get("dst_value") or r.get("target")} for r in raw_relations]
        findings = _filter(db.list_findings(limit=5000, program_id=pid), s)
        # Recon only persists subdomain-type targets, so a domain-type target is
        # usually absent. Fall back to the program's in-scope root domains from
        # scope rules so the Domains tab is never misleadingly empty.
        domain_rows = [t for t in targets if t.get("type") == "domain"]
        if not domain_rows:
            rules = db.list_scope_rules(int(pid)) if pid else []
            domain_rows = _filter(
                [{"value": r.get("value"), "type": "domain",
                  "criticality": r.get("source") or "scope"}
                 for r in rules
                 if r.get("target_type") == "domain"
                 and (r.get("kind") or "allow") == "allow"],
                s)
        out["subtabs"] = [
            _subtab("domains", "Domains", [["value", "Domain"], ["type", "Type"], ["criticality", "Criticality"]],
                    domain_rows),
            _subtab("subdomains", "Subdomains", [["host", "Host"], ["service", "Service"], ["status", "Status"]], subs),
            _subtab("applications", "Applications", [["name", "Application"], ["asset_value", "Asset"], ["version", "Version"]], apps),
            _subtab("apis", "APIs", [["method", "Method"], ["path", "Path"], ["auth", "Auth"]], apis),
            _subtab("technologies", "Technologies", [["asset_value", "Asset"], ["name", "Technology"], ["version", "Version"]], tech),
            _subtab("relationships", "Relationships", [["source", "Source"], ["relation", "Relation"], ["target", "Target"]], relations),
            _subtab("risk", "Risk Ranking", [["id", "ID"], ["subdomain", "Asset"], ["severity", "Severity"], ["score", "Score"]],
                    sorted([{**f, "subdomain": f.get("subdomain") or f.get("target") or "",
                             "score": _as_float(f.get("cvss")) or _sev_score(f.get("severity"))} for f in findings],
                           key=lambda f: f.get("score", 0), reverse=True)),
        ]
        out["graph"] = {"nodes": targets, "edges": relations}
        return out

    if module_id == "assets":
        targets = _filter(_program_rows(db, pid, "list_targets", limit=5000), s)
        network = _filter(_program_rows(db, pid, "list_network_assets", limit=5000), s)
        apps = _filter(_program_rows(db, pid, "list_applications", limit=2000), s)
        raw_relations = _filter(_program_rows(db, pid, "list_relations", limit=3000), s)
        relations = [{**r, "source": r.get("src_value") or r.get("source"),
                      "target": r.get("dst_value") or r.get("target")} for r in raw_relations]
        out["subtabs"] = [
            _subtab("all", "All Assets", [["value", "Asset"], ["type", "Type"], ["criticality", "Criticality"]], targets),
            _subtab("network", "Network Assets", [["asset_value", "Asset"], ["ip", "IP"], ["asn", "ASN"], ["org", "Organization"]], network),
            _subtab("applications", "Applications", [["name", "Application"], ["asset_value", "Asset"]], apps),
            _subtab("relationships", "Relationships", [["source", "Source"], ["relation", "Relation"], ["target", "Target"]], relations),
        ]
        out["graph"] = {"nodes": targets, "edges": relations}
        return out

    if module_id == "takeover":
        subs = [x for x in db.list_subdomains(limit=5000)
                if "takeover" in str(x.get("service", "")).lower()
                or "vulnerable" in str(x.get("status", "")).lower()]
        findings = [f for f in db.list_findings(limit=5000, program_id=pid)
                    if "takeover" in str(f.get("title", "")).lower()
                    or "takeover" in str(f.get("service", "")).lower()]
        subs = _filter(subs, s)
        findings = _filter(findings, s)
        out["cards"] = [{"label": "Candidates", "value": len(subs)},
                        {"label": "Findings", "value": len(findings)}]
        out["subtabs"] = [
            _subtab("candidates", "Candidates",
                    [["host", "Host"], ["service", "Service"], ["status", "Status"], ["severity", "Severity"]], subs),
            _subtab("findings", "Findings",
                    [["id", "ID"], ["subdomain", "Asset"], ["severity", "Severity"], ["status", "Status"]], findings),
        ]
        return out

    if module_id == "recon":
        sources = _program_rows(db, pid, "list_recon_sources", limit=500)
        results = _program_rows(db, pid, "list_recon_results", limit=20000)
        # Annotate each result with its producing source kind so the subtabs can
        # distinguish active vs passive discovery instead of all showing the
        # same unfiltered list. Prefer the raw payload kind, fall back to the
        # source_id -> kind map.
        kind_by_source = {x.get("id"): x.get("kind") for x in sources}
        for r in results:
            r["source_kind"] = ((r.get("raw") or {}).get("kind")
                                or kind_by_source.get(r.get("source_id")))
        # tls_sni results are grouped under Certificate Transparency below,
        # not Active Discovery, so no result appears on two subtabs.
        active_kinds = {
            "wordlist", "permutation", "vhost", "asn", "httpx",
            "subfinder", "dnsx", "cloud", "ports", "amass",
            "assetfinder", "massdns", "nmap",
        }
        cert_kinds = {"crtsh", "cert", "tls_sni"}

        def _by_kinds(kinds: set[str]) -> list[dict]:
            return [r for r in results if r.get("source_kind") in kinds]

        # DNS records are owned by the DNS module's Records subtab; the
        # Recon module no longer mirrors them here. Certificate
        # transparency results (crtsh/cert/tls_sni) get their own
        # "Certificate Transparency" tab (hostnames seen in CT logs, not
        # TLS certificates — those live in DNS > Certificates) and are
        # also folded into the "Subdomains" tab, which shows every
        # discovery source de-duplicated by host as a clean asset list.
        cert_rows = _by_kinds(cert_kinds)
        seen_hosts: set[str] = set()
        subdomain_rows: list[dict] = []
        for r in results:
            host = str(r.get("asset_value") or "")
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)
            subdomain_rows.append(r)

        out["subtabs"] = [
            _subtab("passive", "Passive Discovery", [["id", "ID"], ["kind", "Kind"], ["query", "Query"], ["status", "Status"]], _filter(sources, s)),
            _subtab("active", "Active Discovery", [["asset_value", "Asset"], ["source_kind", "Source"], ["confidence", "Confidence"]], _filter(_by_kinds(active_kinds), s),
                    "No active discovery results yet. Authorize the target root, then run Active or Full."),
            _subtab("certs", "Certificate Transparency", [["asset_value", "Asset"], ["source_kind", "Source"], ["confidence", "Confidence"]], _filter(cert_rows, s)),
            _subtab("subdomains", "Subdomains", [["asset_value", "Host"], ["source_kind", "Source"], ["confidence", "Confidence"]], _filter(subdomain_rows, s)),
            _subtab("tech", "Technology Detection", [["asset_value", "Asset"], ["technology", "Technology"], ["version", "Version"], ["source", "Source"], ["confidence", "Confidence"]], _filter([{"asset_value": r.get("asset_value"), "technology": r.get("name"), "version": r.get("version"), "source": r.get("source"), "confidence": r.get("confidence")} for r in _program_rows(db, pid, "list_technology_stacks", limit=1000)], s)),
        ]
        return out

    if module_id == "dns":
        target_values = [t["value"] for t in _program_rows(db, pid, "list_targets", limit=500)]
        rows = db.list_dns_for_targets(target_values, limit=5000)
        certs = db.list_certs_for_targets(target_values, limit=5000)
        # dnsx results from the recon pipeline (kind="dnsx") — flatten each
        # result's record lists into individual DNS record rows. Annotate
        # each result with its source kind (mirroring the recon module).
        sources = _program_rows(db, pid, "list_recon_sources", limit=500)
        kind_by_source = {x.get("id"): x.get("kind") for x in sources}
        dnsx_rows: list[dict] = []
        try:
            dnsx_results = _program_rows(db, pid, "list_recon_results", limit=5000)
            for r in dnsx_results:
                r["source_kind"] = ((r.get("raw") or {}).get("kind")
                                    or kind_by_source.get(r.get("source_id")))
                if r.get("source_kind") not in ("dnsx", "massdns"):
                    continue
                raw = r.get("raw") or {}
                host = r.get("asset_value") or ""
                if not host:
                    continue
                for rectype in ("a_records", "aaaa_records", "cname_records",
                                 "mx_records", "txt_records", "ns_records"):
                    for val in raw.get(rectype, []) or []:
                        dnsx_rows.append({
                            "record_type": rectype.replace("_records", "").upper(),
                            "name": host,
                            "value": val,
                            "ttl": "",
                            "source": r.get("source_kind") or "dnsx",
                        })
        except Exception:
            dnsx_rows = []
        out["subtabs"] = [
            _subtab("records", "Records", [["record_type", "Type"], ["name", "Name"], ["value", "Value"], ["ttl", "TTL"]], _filter(rows, s)),
            _subtab("dnsx", "DNS Resolution (dnsx / massdns)", [["record_type", "Type"], ["name", "Name"], ["value", "Value"], ["source", "Source"], ["ttl", "TTL"]], _filter(dnsx_rows, s)),
            _subtab("certs", "Certificates", [["subject", "Subject"], ["issuer", "Issuer"], ["not_after", "Not After"]], _filter(certs, s)),
        ]
        return out

    if module_id == "mobile":
        apps = _filter(_program_rows(db, pid, "list_mobile_apps", limit=200), s)
        comps = _filter(_program_rows(db, pid, "list_mobile_components", limit=1000), s)
        exported = [c for c in comps if c.get("exported")]
        endpoints = _filter(_program_rows(db, pid, "list_api_endpoints", limit=3000), s)
        mobile_eps = [e for e in endpoints if e.get("source") == "mobile"]
        bindings = {a.get("id"): a for a in apps}
        for c in comps:
            app = bindings.get(c.get("app_id")) or {}
            c["package_name"] = app.get("package_name", "")
        out["cards"] = [
            {"label": "Apps", "value": len(apps)},
            {"label": "Components", "value": len(comps)},
            {"label": "Exported", "value": len(exported)},
            {"label": "Endpoints", "value": len(mobile_eps)},
            {"label": "High Risk", "value": sum(
                1 for a in apps
                if (a.get("risk_score") or 0) >= 50
                or a.get("risk_band") in ("high", "critical"))},
        ]
        # Version diffs (latest vs previous build per package) + SBOM rows.
        diff_rows: list[dict] = []
        sbom_rows: list[dict] = []
        try:
            from ..platform.mobile.diff import diff_apps
            from ..platform.mobile.models import MobileApp, SdkInfo
            from ..platform.mobile.reporting import to_cyclonedx

            by_package: dict[str, list[dict]] = {}
            for row in apps:
                by_package.setdefault(row.get("package_name") or "", []).append(row)
            for package, versions in by_package.items():
                if len(versions) >= 2 and package:
                    latest = db.get_mobile_app(versions[0]["id"])
                    previous = db.get_mobile_app(versions[1]["id"])
                    if latest and previous:
                        diff = diff_apps(previous, latest)
                        for comp in diff.get("newly_exported_components") or []:
                            diff_rows.append({
                                "package_name": package,
                                "from_version": diff.get("from_version"),
                                "to_version": diff.get("to_version"),
                                "change": "newly_exported",
                                "detail": f"{comp.get('kind')}:{comp.get('name')}",
                            })
                        if diff.get("signing_key_changed"):
                            diff_rows.append({
                                "package_name": package,
                                "from_version": diff.get("from_version"),
                                "to_version": diff.get("to_version"),
                                "change": "signing_key_changed", "detail": "signer differs",
                            })
                        for perm in diff.get("permissions_added") or []:
                            diff_rows.append({
                                "package_name": package,
                                "from_version": diff.get("from_version"),
                                "to_version": diff.get("to_version"),
                                "change": "permission_added", "detail": perm,
                            })
                for row in versions[:1]:
                    pseudo = MobileApp(
                        package_name=row.get("package_name") or "",
                        version_name=row.get("version_name") or "",
                        version_code=row.get("version_code") or "",
                        sha256=row.get("sha256") or "",
                        framework=row.get("framework") or "",
                        platform=row.get("platform") or "android",
                        sdks=[SdkInfo(name=str(s.get("name") or ""),
                                      category=str(s.get("category") or ""),
                                      version=str(s.get("version") or ""))
                              for s in (row.get("sdks") or [])],
                        native_libraries_detail=list(
                            row.get("native_libraries_detail") or []),
                    )
                    for component in to_cyclonedx(pseudo)["components"]:
                        sbom_rows.append({
                            "package_name": pseudo.package_name,
                            "component": component.get("name"),
                            "version": component.get("version"),
                            "group": component.get("group"),
                            "purl": component.get("purl"),
                        })
        except Exception:
            diff_rows, sbom_rows = [], []
        out["subtabs"] = [
            _subtab("apps", "Apps",
                    [["package_name", "Package"], ["label", "Label"],
                     ["version_name", "Version"], ["target_sdk", "Target SDK"],
                     ["platform", "Platform"], ["framework", "Framework"],
                     ["risk_band", "Risk"], ["risk_score", "Score"],
                     ["sha256", "SHA256"]], apps),
            _subtab("components", "Components",
                    [["package_name", "Package"], ["kind", "Kind"], ["name", "Name"],
                     ["exported", "Exported"], ["permission", "Permission"]], comps),
            _subtab("exported", "Exported Components",
                    [["package_name", "Package"], ["kind", "Kind"], ["name", "Name"],
                     ["permission", "Permission"]], exported),
            _subtab("endpoints", "Mobile Endpoints",
                    [["method", "Method"], ["path", "Path"], ["auth_type", "Auth"]], mobile_eps),
            _subtab("diffs", "Version Diffs",
                    [["package_name", "Package"], ["from_version", "From"],
                     ["to_version", "To"], ["change", "Change"],
                     ["detail", "Detail"]], diff_rows,
                    empty="No security-relevant changes between successive builds."),
            _subtab("sbom", "SBOM",
                    [["package_name", "Package"], ["component", "Component"],
                     ["version", "Version"], ["group", "Group"],
                     ["purl", "PURL"]], sbom_rows[:1000],
                    empty="No SDK/native components recorded."),
        ]
        return out

    if module_id in ("network", "cloud", "storage"):
        assets = _filter(_program_rows(db, pid, "list_network_assets", limit=2000), s)
        scans = _filter(_program_rows(db, pid, "list_port_scans", limit=5000), s)
        services = _filter(_program_rows(db, pid, "list_network_services", limit=2000), s)
        banners = _filter(_program_rows(db, pid, "list_banner_evidence", limit=2000), s)
        history = _filter(_program_rows(db, pid, "list_network_timeline", limit=2000), s)
        exposures = _filter(_program_rows(db, pid, "list_network_exposures", limit=2000), s)
        service_cols = [["asset_value", "Asset"], ["ip", "IP"], ["port", "Port"],
                        ["protocol", "Protocol"], ["service", "Service"],
                        ["category", "Category"], ["version", "Version"],
                        ["risk_level", "Risk"], ["confidence", "Confidence"],
                        ["source", "Source"]]
        scan_cols = [["asset_value", "Asset"], ["ip", "IP"], ["port", "Port"],
                     ["protocol", "Protocol"], ["state", "State"],
                     ["service", "Service"], ["version", "Version"],
                     ["last_seen", "Last Seen"]]
        if module_id == "network":
            out["subtabs"] = [
                _subtab("ports", "Ports", scan_cols, scans),
                _subtab("services", "Services", service_cols, services),
                _subtab("exposures", "Exposures", [["asset_value", "Asset"], ["exposure_type", "Type"], ["severity", "Severity"], ["score", "Score"]], exposures),
                _subtab("banners", "Banners", [["asset_value", "Asset"], ["ip", "IP"], ["port", "Port"], ["protocol", "Protocol"], ["raw", "Banner"], ["digest", "Digest"], ["source", "Source"]], banners),
                _subtab("assets", "Network Assets", [["asset_value", "Asset"], ["ip", "IP"], ["asn", "ASN"], ["org", "Organization"]], assets),
                _subtab("history", "History", [["created_at", "When"], ["event", "Event"], ["asset_value", "Asset"], ["new_value", "Detail"], ["source", "Source"]], history),
            ]
        elif module_id == "cloud":
            cloud = [a for a in assets if a.get("cloud")]
            out["subtabs"] = [_subtab("cloud", "Cloud Assets",
                [["asset_value", "Asset"], ["cloud", "Cloud"], ["asn", "ASN"], ["org", "Organization"]], cloud)]
        else:
            storage = [e for e in exposures if "storage" in str(e.get("exposure_type", "")).lower()
                       or "bucket" in str(e.get("evidence", "")).lower()]
            out["subtabs"] = [_subtab("storage", "Storage Exposures",
                [["asset_value", "Asset"], ["exposure_type", "Type"], ["severity", "Severity"], ["score", "Score"]], storage)]
        return out

    if module_id in ("technologies", "javascript", "api", "graphql", "parameters", "historical"):
        if module_id == "technologies":
            out["subtabs"] = [_subtab("stacks", "Stacks",
                [["asset_value", "Asset"], ["name", "Technology"], ["category", "Category"], ["version", "Version"]],
                _filter(_program_rows(db, pid, "list_technology_stacks", limit=2000), s))]
        elif module_id == "javascript":
            files = _filter(_program_rows(db, pid, "list_js_files", limit=1000), s)
            endpoints = _program_rows(db, pid, "list_js_endpoints", limit=3000)
            secrets = _program_rows(db, pid, "list_js_secrets", limit=3000)
            libraries = _program_rows(db, pid, "list_js_libraries", limit=3000)
            out["subtabs"] = [
                _subtab("files", "Files", [["url", "URL"], ["size", "Size"], ["sha256", "SHA256"], ["source_map_url", "Source Map"]], files),
                _subtab("endpoints", "Endpoints", [["method", "Method"], ["url", "URL"], ["line", "Line"], ["confidence", "Confidence"]], endpoints),
                _subtab("secrets", "Secret Candidates", [["kind", "Kind"], ["redacted_preview", "Preview"], ["entropy", "Entropy"], ["line", "Line"]], secrets),
                _subtab("libraries", "Libraries", [["name", "Name"], ["version", "Version"], ["source", "Source"]], libraries),
            ]
            out["evidence"] = [
                {"kind": "javascript",
                 "asset": (r.get("evidence") or {}).get("js_file", ""),
                 "detail": f"{r.get('kind', '')} {r.get('redacted_preview', '')}",
                 "source": "js", "created_at": r.get("created_at", ""),
                 "raw": json.dumps(r.get("evidence") or {}, default=str)[:2000]}
                for r in secrets
            ]
        elif module_id == "api":
            specs = _filter(_program_rows(db, pid, "list_api_specs", limit=1000), s)
            endpoints = _filter(_program_rows(db, pid, "list_api_endpoints", limit=3000), s)
            tests = _filter(_program_rows(db, pid, "list_api_tests", limit=3000), s)
            graphql = _filter(_program_rows(db, pid, "list_api_graphql", limit=1000), s)
            profiles = _filter(_program_rows(db, pid, "list_auth_profiles", limit=1000), s)
            access_tests = _filter(_program_rows(db, pid, "list_access_tests", limit=3000), s)
            permission_map = _filter(_program_rows(db, pid, "list_permission_map", limit=3000), s)
            out["subtabs"] = [
                _subtab("specs", "Specifications", [["id", "ID"], ["format", "Format"], ["source", "Source"], ["content_hash", "SHA256"]], specs),
                _subtab("rest", "REST", [["method", "Method"], ["path", "Path"], ["auth_type", "Auth"], ["source", "Source"]], endpoints),
                _subtab("graphql", "GraphQL", [["id", "ID"], ["endpoint_id", "Endpoint"], ["schema_hash", "Schema Hash"], ["types", "Types"]], graphql),
                _subtab("tests", "API Tests", [["id", "ID"], ["endpoint_id", "Endpoint"], ["kind", "Kind"], ["status", "Status"], ["created_at", "Timestamp"]], tests),
                _subtab("profiles", "Access Profiles", [["id", "ID"], ["name", "Name"], ["role", "Role"], ["user_ref", "User"], ["scopes", "Scopes"]], profiles),
                _subtab("access", "Access Tests", [["id", "ID"], ["endpoint_id", "Endpoint"], ["kind", "Kind"], ["status", "Status"], ["created_at", "Timestamp"]], access_tests),
                _subtab("map", "Permission Map", [["endpoint_id", "Endpoint"], ["role", "Role"], ["method", "Method"], ["allowed", "Allowed"], ["status", "Status"]], permission_map),
            ]
            out["evidence"] = [
                {"kind": "api-test", "asset": str(r.get("path", "")),
                 "detail": f"{r.get('kind', '')} {r.get('status', '')}",
                 "source": "api", "created_at": r.get("created_at", ""),
                 "raw": json.dumps(r.get("evidence") or {}, default=str)[:2000]}
                for r in tests
            ] + [
                {"kind": "access-test", "asset": str(r.get("path", "")),
                 "detail": f"{r.get('kind', '')} {r.get('status', '')}",
                 "source": "access", "created_at": r.get("created_at", ""),
                 "raw": json.dumps(r.get("evidence") or {}, default=str)[:2000]}
                for r in access_tests
            ]
        elif module_id == "graphql":
            endpoints = [e for e in _program_rows(db, pid, "list_api_endpoints", limit=2000)
                         if "graphql" in str(e.get("path", "")).lower()]
            schemas = _filter(_program_rows(db, pid, "list_api_graphql", limit=1000), s)
            out["subtabs"] = [
                _subtab("endpoints", "GraphQL Endpoints",
                    [["method", "Method"], ["path", "Path"], ["auth_type", "Auth"], ["source", "Source"]], _filter(endpoints, s)),
                _subtab("schemas", "Schemas",
                    [["id", "ID"], ["endpoint_id", "Endpoint"], ["schema_hash", "Schema Hash"], ["types", "Types"], ["queries", "Queries"]], schemas),
            ]
        elif module_id == "parameters":
            out["subtabs"] = [_subtab("params", "Parameters",
                [["name", "Name"], ["location", "Location"], ["value", "Value"], ["source", "Source"]],
                _filter(_program_rows(db, pid, "list_web_parameters", limit=3000), s))]
        else:
            urls = _filter(_program_rows(db, pid, "list_web_urls", limit=3000), s)
            out["subtabs"] = [_subtab("historical", "Historical URLs",
                [["url", "URL"], ["method", "Method"], ["status", "Status"], ["source", "Source"], ["created_at", "Collected"]], urls)]
        return out

    if module_id == "crawler":
        jobs = _filter(_program_rows(db, pid, "list_crawl_jobs", limit=500), s)
        urls = _filter(_program_rows(db, pid, "list_crawl_urls", limit=3000), s)
        endpoints = _filter(_program_rows(db, pid, "list_endpoints", limit=2000), s)
        params = _filter(_program_rows(db, pid, "list_parameters", limit=2000), s)
        raw_forms = _program_rows(db, pid, "list_crawl_forms", limit=1000)
        # list_crawl_forms returns url_id, not the URL; join it back from the
        # crawl URLs and flatten field names so the Forms tab is readable.
        url_by_id = {u.get("id"): u.get("url") for u in
                     _program_rows(db, pid, "list_crawl_urls", limit=5000)}
        forms = _filter([
            {**f, "url": url_by_id.get(f.get("url_id"), ""),
             "fields": ", ".join(str(x) for x in (f.get("fields") or []))}
            for f in raw_forms
        ], s)
        js = _filter(_program_rows(db, pid, "list_js_files", limit=1000), s)
        out["subtabs"] = [
            _subtab("urls", "URLs", [["url", "URL"], ["method", "Method"], ["status", "Status"]], urls),
            _subtab("endpoints", "Endpoints", [["method", "Method"], ["path", "Path"], ["auth", "Auth"]], endpoints),
            _subtab("params", "Parameters", [["name", "Name"], ["location", "Location"], ["value", "Value"]], params),
            _subtab("js", "JavaScript", [["url", "URL"], ["size", "Size"], ["sha256", "SHA256"]], js),
            _subtab("forms", "Forms", [["url", "URL"], ["method", "Method"], ["action", "Action"], ["fields", "Fields"]], forms),
            _subtab("jobs", "Jobs", [["id", "ID"], ["seed", "Seed"], ["status", "Status"], ["pages", "Pages"]], jobs),
        ]
        return out

    if module_id in ("metadata", "email"):
        if module_id == "metadata":
            out["subtabs"] = [
                _subtab("meta", "Domain Metadata", [["domain", "Domain"], ["registrar", "Registrar"], ["country", "Country"], ["asn", "ASN"]],
                        _filter(_program_rows(db, pid, "list_domain_metadata", limit=1000), s)),
                _subtab("whois", "WHOIS", [["domain", "Domain"], ["registrar", "Registrar"], ["registrant_org", "Registrant"]],
                        _filter(_program_rows(db, pid, "list_whois", limit=1000), s)),
            ]
        else:
            out["subtabs"] = [
                _subtab("infra", "Mail Infrastructure", [["domain", "Domain"], ["provider", "Provider"], ["mx", "MX"], ["spf", "SPF"], ["dmarc", "DMARC"]],
                        _filter(_program_rows(db, pid, "list_email_infrastructure", limit=1000), s)),
                _subtab("findings", "Mail Findings", [["domain", "Domain"], ["check", "Check"], ["severity", "Severity"], ["score", "Score"]],
                        _filter(_program_rows(db, pid, "list_mail_security_findings", limit=1000), s)),
            ]
        return out

    if module_id == "fingerprints":
        out["subtabs"] = [
            _subtab("services", "Service Fingerprints",
                    [["asset_value", "Asset"], ["port", "Port"],
                     ["protocol", "Protocol"], ["service", "Service"],
                     ["version", "Version"], ["confidence", "Confidence"]],
                    _filter(_program_rows(db, pid, "list_service_fingerprints", limit=2000), s)),
            _subtab("favicons", "Favicon Fingerprints",
                    [["asset_value", "Asset"], ["url", "URL"],
                     ["sha256", "SHA256"], ["size", "Size"],
                     ["source", "Source"]],
                    _filter(_program_rows(db, pid, "list_favicon_fingerprints", limit=2000), s)),
            _subtab("technologies", "Technology Fingerprints",
                    [["asset_value", "Asset"], ["technology", "Technology"],
                     ["category", "Category"], ["version", "Version"],
                     ["source", "Source"], ["confidence", "Confidence"]],
                    _filter(_program_rows(db, pid, "list_tech_hits", limit=2000), s)),
        ]
        return out

    if module_id == "attack-paths":
        targets = _filter(_program_rows(db, pid, "list_targets", limit=2000), s)
        raw_relations = _filter(_program_rows(db, pid, "list_relations", limit=3000), s)
        relations = [{**r, "source": r.get("src_value") or r.get("source"),
                      "target": r.get("dst_value") or r.get("target")} for r in raw_relations]
        out["subtabs"] = [
            _subtab("graph", "Relationship Graph", [["source", "Source"], ["relation", "Relation"], ["target", "Target"]], relations),
            _subtab("assets", "Assets", [["value", "Asset"], ["type", "Type"], ["criticality", "Criticality"]], targets),
        ]
        out["graph"] = {"nodes": targets, "edges": relations}
        return out

    if module_id in ("security", "auth", "authz", "misconfig", "disclosure",
                     "headers", "tls", "csp", "cors", "library-cve",
                     "hostheader", "crlf", "cache-deception", "graphql-depth",
                     "idor-scale", "race", "smuggling", "websocket",
                     "upload-xss", "openapi-ingest", "content-discovery",
                     "cms-pack", "pii-sweep", "takeover-enrich", "jwt-attacks",
                     "ssrf-depth", "dns-deep", "storage-probe", "biz-logic",
                     "takeover-verify", "dns-email"):
        check = None if module_id == "security" else module_id
        evidence, findings = _security_rows(db, pid, check)
        evidence = _filter(evidence, s)
        findings = _filter(findings, s)
        out["subtabs"] = [
            _subtab("findings", "Findings", [["id", "ID"], ["title", "Title"], ["asset", "Asset"], ["source", "Source"], ["severity", "Severity"], ["confidence", "Confidence"]], findings),
            _subtab("evidence", "Evidence", [["id", "ID"], ["check_name", "Check"], ["asset", "Asset"], ["description", "Description"], ["created_at", "Created"]], evidence),
        ]
        http_evidence: list[dict] = []
        if check in ("headers", "csp") and pid:
            http_rows = db.list_http_observations(
                int(pid), kind="header" if check == "headers" else None,
                limit=1000)
            if check == "csp":
                http_rows = [r for r in http_rows
                             if "content-security-policy" in str(r.get("key", "")).lower()]
            http_rows = _filter(http_rows, s)
            out["subtabs"].append(_subtab(
                "http", "HTTP", [["id", "ID"], ["key", "Header"], ["value", "Value"],
                                 ["severity", "Severity"], ["rule_id", "Rule"]],
                http_rows))
            http_evidence.extend({
                "kind": "http", "asset": str(r.get("key", "")),
                "detail": str(r.get("value", ""))[:500],
                "source": str(r.get("rule_id", "http")),
                "created_at": r.get("created_at", ""),
                "raw": json.dumps(r.get("evidence") or {}, default=str)[:2000]}
                for r in http_rows)
        if check == "upload-xss":
            findings_tab, evidence_tab = out["subtabs"][0], out["subtabs"][1]
            out["subtabs"] = [
                findings_tab,
                _subtab("endpoints", "Endpoints",
                        [["endpoint", "Endpoint"], ["field", "Field"],
                         ["source", "Source"], ["probes", "Probes"],
                         ["accepted", "Accepted"],
                         ["active_served", "Active Served"],
                         ["dangerous_accepted", "Dangerous Accepted"]],
                        _upload_endpoint_rows(evidence),
                        "No upload endpoints probed yet. Running the check "
                        "discovers endpoints from crawl forms, parameter "
                        "intel, and upload pages."),
                _subtab("probes", "Probes",
                        [["id", "ID"], ["probe_id", "Probe"],
                         ["endpoint", "Endpoint"], ["field", "Field"],
                         ["filename", "Filename"], ["status", "Status"],
                         ["accepted", "Accepted"],
                         ["fetch_url", "Fetched URL"],
                         ["fetch_content_type", "Fetch Content-Type"],
                         ["marker_in_fetch", "Marker Retrieved"]],
                        _upload_probe_rows(evidence),
                        "No upload probes yet. Run the Upload XSS Check."),
                evidence_tab,
            ]
        out["evidence"] = [{"kind": "security", "asset": e.get("asset", ""),
                            "detail": e.get("description", ""), "source": e.get("check_name", "security"),
                            "created_at": e.get("created_at", ""), "raw": e.get("raw_data", "")[:2000]}
                           for e in evidence] + http_evidence
        return out

    if module_id == "active-confirm":
        candidates = _filter(
            db.list_vuln_candidates(int(pid), None, None, 1000), s) if pid else []
        out["cards"] = [
            {"label": "Candidates", "value": len(candidates)},
            {"label": "Confirmed",
             "value": sum(1 for c in candidates
                          if str(c.get("status", "")).lower()
                          in ("confirmed", "vulnerable"))},
        ]
        out["subtabs"] = [
            _subtab("candidates", "Confirmed Candidates",
                    [["id", "ID"], ["class", "Class"], ["status", "Status"],
                     ["confidence", "Confidence"], ["location", "Location"]],
                    candidates),
        ]
        return out

    if module_id == "findings":
        rows = _filter(db.list_findings(limit=5000, program_id=pid), s)
        out["subtabs"] = [_subtab("findings", "Findings",
            [["id", "ID"], ["subdomain", "Asset"], ["service", "Service"], ["severity", "Severity"],
             ["confidence", "Confidence"], ["status", "Status"], ["assignee", "Assignee"],
             ["evidence", "Evidence"], ["created_at", "Created"], ["updated_at", "Updated"]], rows)]
        return out

    if module_id == "evidence":
        rows = _filter(_evidence(db, pid), s)
        out["subtabs"] = [_subtab("evidence", "Evidence",
            [["kind", "Kind"], ["asset", "Asset"], ["detail", "Detail"], ["source", "Source"], ["created_at", "Created"]], rows)]
        out["evidence"] = rows
        return out

    if module_id == "reports":
        reports = db.list_reports(limit=500, program_id=pid)
        out["subtabs"] = [_subtab("reports", "Reports",
            [["id", "ID"], ["scan_id", "Scan"], ["format", "Format"], ["path", "Path"], ["created_at", "Created"]], reports)]
        return out

    if module_id == "timeline":
        rows = _filter(_program_rows(db, pid, "list_timeline", limit=3000), s)
        out["subtabs"] = [_subtab("timeline", "Timeline",
            [["asset_value", "Asset"], ["event", "Event"], ["source", "Source"], ["created_at", "Created"]], rows)]
        return out

    if module_id == "workers":
        out["subtabs"] = [
            _subtab("workers", "Workers", [["worker_id", "Worker"], ["status", "Status"], ["processed", "Processed"], ["failed", "Failed"]], db.list_workers()),
            _subtab("tasks", "Tasks", [["id", "ID"], ["name", "Task"], ["queue", "Queue"], ["status", "Status"]], db.list_tasks(limit=500)),
        ]
        return out

    if module_id == "settings":
        data = cfg.model_dump() if isinstance(cfg, Config) else (cfg or {})
        out["subtabs"] = [
            _subtab("config", "Configuration", [["key", "Key"], ["value", "Value"]],
                    [{"key": k, "value": str(v)} for k, v in data.items()]),
            _subtab("roles", "Roles", [["name", "Role"], ["permissions", "Permissions"]],
                    [{"name": r["name"], "permissions": ", ".join(r.get("permissions") or [])} for r in db.list_roles()]),
        ]
        return out

    if module_id == "tasks":
        tasks = db.list_tasks(limit=500)
        jobs = db.list_jobs(limit=200)
        out["cards"] = [
            {"label": "Queued", "value": sum(1 for t in tasks if t.get("status") == "queued")},
            {"label": "Running", "value": sum(1 for t in tasks if t.get("status") == "running")},
            {"label": "Failed", "value": sum(1 for t in tasks if t.get("status") == "failed")},
            {"label": "Jobs", "value": len(jobs)},
        ]
        out["subtabs"] = [
            _subtab("tasks", "Tasks",
                    [["id", "ID"], ["name", "Task"], ["queue", "Queue"],
                     ["status", "Status"], ["attempts", "Attempts"],
                     ["worker", "Worker"], ["updated_at", "Updated"]], tasks),
            _subtab("jobs", "Jobs",
                    [["id", "ID"], ["root", "Target"], ["status", "Status"],
                     ["worker", "Worker"], ["updated_at", "Updated"]], jobs),
        ]
        return out
    if module_id == "workflows":
        from ..workflow.engine import module_names
        states = db.workflow_states()
        if pid:
            states = [s for s in states
                      if str(s.get("program_id")) == str(pid)]
        out["subtabs"] = [
            _subtab("states", "Run States",
                    [["module", "Module"], ["root", "Target"],
                     ["status", "Status"], ["finished_at", "Finished"]],
                    states, "No workflow modules have run yet."),
            _subtab("modules", "Modules", [["name", "Module"]],
                    [{"name": name} for name in module_names()],
                    "No workflow modules registered."),
        ]
        return out
    if module_id == "integrations":
        data = cfg.model_dump() if isinstance(cfg, Config) else (cfg or {})
        settings = data.get("settings", {}) or {}
        integ = settings.get("integrations", {}) or {}
        keys = [("slack_webhook", "Slack"), ("jira_base", "Jira"),
                ("jira_token", "Jira token"), ("github_repo", "GitHub"),
                ("github_token", "GitHub token"), ("splunk_hec", "Splunk HEC")]
        rows = [{"name": label, "key": key,
                 "configured": "configured" if integ.get(key) else "not configured"}
                for key, label in keys]
        out["subtabs"] = [
            _subtab("integrations", "Integrations",
                    [["name", "Integration"], ["key", "Setting"],
                     ["configured", "State"]], rows,
                    "No integrations configured."),
            _subtab("notifications", "Notifications",
                    [["id", "ID"], ["channel", "Channel"], ["created_at", "Created"]],
                    db.list_notifications(limit=200)),
        ]
        return out

    if module_id == "deep-assessment":
        boundaries: list[dict] = []
        hypotheses: list[dict] = []
        flows: list[dict] = []
        if pid:
            try:
                boundaries = _filter(
                    db.list_trust_boundaries(int(pid), limit=500), s)
            except Exception:
                boundaries = []
            try:
                from ..platform.vuln.deep_assessment import (
                    DEEP_CATEGORIES,
                    infer_flows,
                )
                hypotheses = _filter([
                    h for h in db.list_hypotheses(int(pid), limit=500)
                    if h.get("category") in DEEP_CATEGORIES], s)
                profiles = db.list_endpoint_profiles(int(pid), limit=2000)
                flows = [{
                    "host": f.get("host"),
                    "finalize_url": f.get("finalize_url"),
                    "steps": " -> ".join(f.get("steps") or []),
                    "verification": (f.get("verification") or {}).get("status"),
                    "sequence_binding": f.get("sequence_binding_observed"),
                } for f in infer_flows(profiles)]
            except Exception:
                hypotheses, flows = [], []
        out["cards"] = [
            {"label": "Trust Boundaries", "value": len(boundaries)},
            {"label": "High Risk (>=40)", "value": sum(
                1 for b in boundaries
                if int(b.get("risk_points") or 0) >= 40)},
            {"label": "Deep Hypotheses", "value": len(hypotheses)},
            {"label": "Inferred Flows", "value": len(flows)},
        ]
        out["subtabs"] = [
            _subtab("boundaries", "Trust Boundaries",
                    [["url", "URL"], ["method", "Method"],
                     ["parameter", "Parameter"], ["kind", "Kind"],
                     ["location", "Location"], ["source_trust", "Source Trust"],
                     ["sink", "Sink"], ["risk_points", "Risk"]],
                    boundaries),
            _subtab("hypotheses", "Deep Hypotheses",
                    [["category", "Category"], ["statement", "Statement"],
                     ["priority", "Priority"], ["url", "URL"]],
                    hypotheses),
            _subtab("flows", "Inferred Flows",
                    [["host", "Host"], ["finalize_url", "Terminal Step"],
                     ["steps", "Steps"], ["verification", "Verification"],
                     ["sequence_binding", "Sequence Binding"]],
                    flows),
        ]
        return out

    if module_id == "source-assessment":
        sinks: list[dict] = []
        src_hypotheses: list[dict] = []
        if pid:
            try:
                sinks = _filter(
                    db.list_source_sinks(int(pid), limit=500)
                    if hasattr(db, "list_source_sinks") else [], s)
            except Exception:
                sinks = []
            try:
                from ..platform.source_assessment import SOURCE_CATEGORIES

                def _has_source_signal(hyp: dict) -> bool:
                    return any(
                        isinstance(sig, dict) and "sink_kind" in sig
                        for sig in (hyp.get("signals") or []))

                src_hypotheses = _filter([
                    h for h in db.list_hypotheses(int(pid), limit=500)
                    if h.get("category") in SOURCE_CATEGORIES
                    and _has_source_signal(h)], s)
            except Exception:
                src_hypotheses = []
        out["cards"] = [
            {"label": "Source Sinks", "value": len(sinks)},
            {"label": "Tainted", "value": sum(
                1 for row in sinks if row.get("tainted"))},
            {"label": "Correlated", "value": sum(
                1 for row in sinks if row.get("profile_id") is not None)},
            {"label": "Source Hypotheses", "value": len(src_hypotheses)},
        ]
        out["subtabs"] = [
            _subtab("sinks", "Source Sinks",
                    [["url", "URL"], ["category", "Category"],
                     ["sink_kind", "Sink"], ["file", "File"],
                     ["line", "Line"], ["tainted", "Tainted"],
                     ["confidence", "Confidence"], ["analyzer", "Analyzer"]],
                    sinks),
            _subtab("hypotheses", "Source Hypotheses",
                    [["category", "Category"], ["statement", "Statement"],
                     ["priority", "Priority"], ["url", "URL"]],
                    src_hypotheses),
        ]
        return out

    return out