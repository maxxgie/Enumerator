"""Data adapters for the local GUI.

The GUI never talks to the database directly from the browser.  Every page is
backed by one of these small, read-only functions so the dashboard stays a thin
presentation layer over the existing platform services.
"""

from __future__ import annotations

from typing import Any

from ..core.config import Config


def _limit(value: int | None, default: int = 100) -> int:
    try:
        return max(1, min(int(value or default), 5000))
    except (TypeError, ValueError):
        return default


def resolve_program(db, program_id: int | None) -> int | None:
    if program_id:
        return int(program_id)
    rows = db.list_programs()
    return int(rows[0]["id"]) if rows else None


def _program_rows(db, pid: int | None, name: str, *args, **kwargs) -> list[dict]:
    if not pid:
        return []
    method = getattr(db, name)
    return method(pid, *args, **kwargs)


def overview(db, pid: int | None) -> dict:
    stats = dict(db.stats())
    findings = db.list_findings(limit=5000)
    stats["critical_high"] = sum(
        1 for f in findings if str(f.get("severity", "")).lower() in ("critical", "high"))
    stats["findings_total"] = len(findings)
    stats["open_findings"] = sum(
        1 for f in findings if f.get("status") not in ("resolved", "closed", "false_positive"))
    return {
        "stats": stats,
        "programs": db.list_programs(),
        "findings": findings[:20],
        "scans": db.list_scans(limit=10),
        "jobs": db.list_jobs(limit=10),
        "workers": db.list_workers(),
        "tasks": db.list_tasks(limit=10),
        "reports": db.list_reports(limit=10),
        "notifications": db.list_notifications(limit=10),
        "severity": db.severity_distribution(),
        "providers": db.provider_distribution(),
        "timeline": _program_rows(db, pid, "list_timeline", limit=20),
    }


def targets(db, pid: int | None) -> dict:
    return {
        "programs": db.list_programs(),
        "targets": _program_rows(db, pid, "list_targets", limit=1000),
        "domains": db.list_domains(limit=500),
        "subdomains": db.list_subdomains(limit=1000),
        "scope_rules": _program_rows(db, pid, "list_scope_rules"),
    }


def attack_surface(db, pid: int | None) -> dict:
    return {
        "targets": _program_rows(db, pid, "list_targets", limit=1000),
        "relations": _program_rows(db, pid, "list_relations", limit=1000),
        "scores": _program_rows(db, pid, "list_scores", limit=500),
        "timeline": _program_rows(db, pid, "list_timeline", limit=500),
        "applications": _program_rows(db, pid, "list_applications", limit=500),
    }


def recon(db, pid: int | None) -> dict:
    return {
        "sources": _program_rows(db, pid, "list_recon_sources", limit=200),
        "results": _program_rows(db, pid, "list_recon_results", limit=1000),
        "tech_hits": _program_rows(db, pid, "list_tech_hits", limit=1000),
        "ip_assets": _program_rows(db, pid, "list_ip_assets", limit=500),
    }


def crawler(db, pid: int | None) -> dict:
    jobs = _program_rows(db, pid, "list_crawl_jobs", limit=100)
    return {
        "jobs": jobs,
        "urls": _program_rows(db, pid, "list_crawl_urls", limit=1000),
        "forms": _program_rows(db, pid, "list_crawl_forms", limit=500),
        "params": _program_rows(db, pid, "list_crawl_params", limit=1000),
        "endpoints": _program_rows(db, pid, "list_endpoints", limit=1000),
        "parameters": _program_rows(db, pid, "list_parameters", limit=1000),
        "stats": _program_rows(db, pid, "crawler_stats") if pid else {},
    }


def dns_intel(db, pid: int | None) -> dict:
    rows: list[dict] = []
    certs: list[dict] = []
    for target in _program_rows(db, pid, "list_targets", limit=200):
        rows.extend(db.list_dns(target["value"], limit=100))
        certs.extend(db.list_certs(target["value"], limit=100))
    return {
        "domains": db.list_domains(limit=500),
        "records": rows[:2000],
        "certificates": certs[:1000],
        "whois": _program_rows(db, pid, "list_whois", limit=500) if pid else [],
    }


def network_intel(db, pid: int | None) -> dict:
    return {
        "assets": _program_rows(db, pid, "list_network_assets", limit=500),
        "services": _program_rows(db, pid, "list_network_services", limit=1000),
        "exposures": _program_rows(db, pid, "list_network_exposures", limit=1000),
        "ports": _program_rows(db, pid, "list_port_observations", limit=1000),
        "scans": _program_rows(db, pid, "list_port_scans", limit=200),
        "banners": _program_rows(db, pid, "list_banner_evidence", limit=500),
        "fingerprints": _program_rows(db, pid, "list_service_fingerprints", limit=500),
        "ip_assets": _program_rows(db, pid, "list_ip_assets", limit=500),
    }


def email_intel(db, pid: int | None) -> dict:
    return {
        "infrastructure": _program_rows(db, pid, "list_email_infrastructure", limit=500),
        "findings": _program_rows(db, pid, "list_mail_security_findings", limit=1000),
        "metadata": _program_rows(db, pid, "list_domain_metadata", limit=500),
        "whois_history": _program_rows(db, pid, "list_whois_history", limit=500),
        "whois": _program_rows(db, pid, "list_whois", limit=500),
    }


def technologies(db, pid: int | None) -> dict:
    return {
        "stacks": _program_rows(db, pid, "list_technology_stacks", limit=1000),
        "hits": _program_rows(db, pid, "list_tech_hits", limit=1000),
        "applications": _program_rows(db, pid, "list_applications", limit=500),
        "favicons": _program_rows(db, pid, "list_favicon_fingerprints", limit=500),
    }


def apis(db, pid: int | None) -> dict:
    return {
        "endpoints": _program_rows(db, pid, "list_api_endpoints", limit=1000),
        "parameters": _program_rows(db, pid, "list_parameters", limit=1000),
        "web_parameters": _program_rows(db, pid, "list_web_parameters", limit=1000),
        "urls": _program_rows(db, pid, "list_web_urls", limit=1000),
    }


def javascript(db, pid: int | None) -> dict:
    return {
        "files": _program_rows(db, pid, "list_js_files", limit=1000),
        "endpoints": _program_rows(db, pid, "list_api_endpoints", limit=1000),
        "secrets": [
            {"file": f["url"], "secret": s}
            for f in _program_rows(db, pid, "list_js_files", limit=500)
            for s in (f.get("secrets") or [])
        ][:1000],
    }


def findings(db, pid: int | None) -> dict:
    rows = db.list_findings(limit=5000)
    if pid:
        rows = [f for f in rows if f.get("program_id") in (None, pid)]
    return {
        "findings": rows,
        "security_findings": db.list_security_findings(limit=1000),
        "notifications": db.list_notifications(limit=100),
        "roles": db.list_roles(),
    }


def workflows(db, pid: int | None) -> dict:
    from ..workflow.engine import module_names
    states = db.workflow_states()
    if pid:
        states = [s for s in states if str(s.get("program_id")) == str(pid)]
    return {"modules": module_names(), "states": states}


def scans(db, pid: int | None) -> dict:
    return {
        "scans": db.list_scans(limit=200),
        "jobs": db.list_jobs(limit=200),
        "tasks": db.list_tasks(limit=200),
        "workers": db.list_workers(),
        "queue": db.task_stats(),
    }


def workers(db, pid: int | None) -> dict:
    return {
        "workers": db.list_workers(),
        "tasks": db.list_tasks(limit=200),
        "queue": db.task_stats(),
        "jobs": db.list_jobs(limit=200),
    }


def reports(db, pid: int | None) -> dict:
    return {
        "reports": db.list_reports(limit=200),
        "meta": db.list_report_meta(limit=200),
        "findings": db.list_findings(limit=1000),
        "scans": db.list_scans(limit=100),
    }


def risk(db, pid: int | None) -> dict:
    scores = _program_rows(db, pid, "list_scores", limit=1000)
    findings = db.list_findings(limit=5000)
    if pid:
        findings = [f for f in findings if f.get("program_id") in (None, pid)]
    return {
        "scores": scores,
        "findings": findings,
        "severity": db.severity_distribution(),
        "providers": db.provider_distribution(),
        "timeline": _program_rows(db, pid, "list_timeline", limit=500),
        "targets": _program_rows(db, pid, "list_targets", limit=500),
    }


def timeline(db, pid: int | None) -> dict:
    return {
        "timeline": _program_rows(db, pid, "list_timeline", limit=2000),
        "targets": _program_rows(db, pid, "list_targets", limit=500),
        "scans": db.list_scans(limit=200),
    }


def integrations(db, pid: int | None, cfg: Config | dict | None = None) -> dict:
    cfg_dict = cfg.model_dump() if isinstance(cfg, Config) else (cfg or {})
    settings = cfg_dict.get("settings", {}) or {}
    integ = settings.get("integrations", {}) or {}
    configured = {}
    for key in ("github_repo", "github_token", "jira_base", "jira_token",
                "slack_webhook", "splunk_hec"):
        configured[key] = bool(integ.get(key))
    return {
        "configured": configured,
        "notifications": db.list_notifications(limit=100),
        "tasks": db.list_tasks(limit=100),
        "workers": db.list_workers(),
    }


def users(db, auth=None) -> dict:
    rows = db.list_users()
    if auth is not None:
        for row in rows:
            try:
                row["sessions"] = auth.list_sessions(row["username"])
            except Exception:  # noqa: BLE001
                row["sessions"] = []
    return {"users": rows, "roles": db.list_roles(),
            "login_history": db.login_history(limit=100)}


def settings(db, cfg: Config | dict | None = None) -> dict:
    cfg_dict = cfg.model_dump() if isinstance(cfg, Config) else (cfg or {})
    return {
        "config": cfg_dict,
        "roles": db.list_roles(),
        "programs": db.list_programs(),
        "meta": {
            "schema_version": db.schema_version(),
            "health": db.health_check(),
        },
    }


def search(db, pid: int | None, query: str) -> dict:
    q = (query or "").strip().lower()
    if not q:
        return {"query": query, "results": {}}
    limit = 1000
    targets = [t for t in _program_rows(db, pid, "list_targets", limit=limit)
               if q in str(t.get("value", "")).lower()]
    findings = [f for f in db.list_findings(limit=limit)
                if q in " ".join(str(f.get(k, "")) for k in
                                 ("subdomain", "service", "target", "status", "severity")).lower()]
    ips = [i for i in db.list_ip(limit=limit)
           if q in str(i.get("ip", "")).lower() or q in str(i.get("org", "")).lower()]
    ports = [p for p in _program_rows(db, pid, "list_port_observations", limit=limit)
             if q in str(p.get("port", "")).lower()
             or q in str(p.get("service", "")).lower()]
    tech = [t for t in _program_rows(db, pid, "list_technology_stacks", limit=limit)
            if q in str(t.get("name", "")).lower()
            or q in str(t.get("category", "")).lower()]
    reports = [r for r in db.list_reports(limit=limit)
               if q in " ".join(str(r.get(k, "")) for k in
                                ("title", "format", "status", "path")).lower()]
    return {"query": query, "results": {
        "targets": targets[:100], "findings": findings[:100], "ips": ips[:100],
        "ports": ports[:100], "technologies": tech[:100], "reports": reports[:100],
    }}


def finding_detail(db, finding_id: int) -> dict | None:
    row = db.get_finding(finding_id)
    if not row:
        return None
    row["comments"] = db.list_finding_comments(finding_id)
    row["events"] = db.list_finding_events(finding_id)
    return row