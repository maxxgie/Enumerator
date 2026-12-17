"""Platform dashboard read-models and explainable risk scoring (spec 19).

The dashboard is a read-only projection over existing data — no new tables.
Each page is a named read model with search/filter/pagination, role-aware
access, and links to detail. The program risk score is a transparent weighted
function of asset criticality, finding severity, and exposure so a researcher
can see exactly why a program ranks where it does.

All actions are read-only; role-gated mutations remain in their owning modules
and are audited there. This module never emits secrets into rendered HTML.
"""

from __future__ import annotations

import html
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..core.config import DashboardConfig

# Page registry: name -> (title, required permission). Read-only pages require
# ``scan:read`` (held by viewer/operator/admin); reports require ``report:read``.
PAGES: dict[str, tuple[str, str]] = {
    "overview": ("Overview", "scan:read"),
    "programs": ("Programs", "scan:read"),
    "assets": ("Assets", "scan:read"),
    "recon": ("Recon", "scan:read"),
    "endpoints": ("Endpoints", "scan:read"),
    "technologies": ("Technologies", "scan:read"),
    "apis": ("APIs", "scan:read"),
    "http": ("HTTP", "scan:read"),
    "js": ("JavaScript", "scan:read"),
    "access": ("Access Control", "scan:read"),
    "auth": ("Auth Security", "scan:read"),
    "vuln": ("Vulnerabilities", "scan:read"),
    "browser": ("Browser", "scan:read"),
    "validate": ("Validations", "scan:read"),
    "parameters": ("Parameters", "scan:read"),
    "deep_assessment": ("Deep Assessment", "scan:read"),
    "source_assessment": ("Source Assessment", "scan:read"),
    "findings": ("Findings", "scan:read"),
    "evidence": ("Evidence", "scan:read"),
    "reports": ("Reports", "report:read"),
    "kb": ("Knowledge Base", "scan:read"),
    "settings": ("Settings", "config:write"),
}

# Canonical navigation order.
PAGE_ORDER = list(PAGES)

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
_LEVELS = [(70, "critical"), (45, "high"), (20, "medium"), (1, "low")]


@dataclass
class RiskScore:
    program_id: int
    score: int
    level: str
    factors: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"program_id": self.program_id, "score": self.score,
                "level": self.level, "factors": self.factors}


def _level(score: int) -> str:
    for threshold, name in _LEVELS:
        if score >= threshold:
            return name
    return "informational"


def risk_score(db, program_id: int,
               config: DashboardConfig | None = None) -> RiskScore:
    """Explainable program risk = f(asset criticality, severity, exposure)."""
    cfg = config or DashboardConfig()  # type: ignore[call-arg]
    sev_w = cfg.severity_weight
    findings = db.list_findings(limit=100000, program_id=program_id)
    targets = db.list_targets(program_id, limit=100000)
    exposures = db.list_network_exposures(program_id, limit=100000)

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev = (f.get("severity") or "informational").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
    sev_points = sum(sev_w.get(sev, 0) * n for sev, n in sev_counts.items())

    crit_points = sum(int(t.get("criticality") or 0)
                      for t in targets) * cfg.criticality_weight
    exposure_points = len(exposures) * cfg.exposure_weight

    raw = sev_points + crit_points + exposure_points
    score = max(0, min(100, raw))

    factors = [
        {"factor": "finding_severity", "points": sev_points,
         "detail": {s: sev_counts[s] for s in _SEVERITY_ORDER if s in sev_counts}},
        {"factor": "asset_criticality", "points": crit_points,
         "detail": {"assets": len(targets),
                    "weight": cfg.criticality_weight}},
        {"factor": "exposure", "points": exposure_points,
         "detail": {"exposures": len(exposures),
                    "weight": cfg.exposure_weight}},
    ]
    return RiskScore(program_id=program_id, score=score,
                     level=_level(score), factors=factors)


def _filter(rows: list[dict], search: str | None) -> list[dict]:
    if not search:
        return rows
    needle = search.lower()
    out = []
    for r in rows:
        blob = " ".join(str(v).lower() for v in r.values()
                        if isinstance(v, (str, int, float)))
        if needle in blob:
            out.append(r)
    return out


def _paginate(rows: list[dict], limit: int, offset: int) -> tuple[list[dict], int]:
    total = len(rows)
    return rows[offset:offset + limit], total


def _overview(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    rs = risk_score(db, program_id, cfg)
    stats = dict(db.stats())
    stats["program_risk"] = rs.score
    stats["program_risk_level"] = rs.level
    try:
        from ..platform.vuln.deep_assessment import DEEP_CATEGORIES
        boundaries = db.list_trust_boundaries(program_id, limit=100000) \
            if hasattr(db, "list_trust_boundaries") else []
        stats["trust_boundaries"] = len(boundaries)
        stats["high_risk_boundaries"] = sum(
            1 for b in boundaries if int(b.get("risk_points") or 0) >= 40)
        stats["deep_hypotheses"] = len([
            h for h in db.list_hypotheses(program_id, limit=100000)
            if h.get("category") in DEEP_CATEGORIES])
        source_sinks = db.list_source_sinks(program_id, limit=100000) \
            if hasattr(db, "list_source_sinks") else []
        stats["source_sinks"] = len(source_sinks)
        stats["source_sinks_tainted"] = sum(
            1 for s in source_sinks if s.get("tainted"))
    except Exception:
        stats.setdefault("trust_boundaries", 0)
    return [stats]


def _programs(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    rows = []
    for p in db.list_programs():
        rows.append({**p, "risk": risk_score(db, p["id"], cfg).score})
    return rows


def _assets(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_targets(program_id, limit=100000)


def _recon(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_recon_sources(program_id, limit=100000)


def _endpoints(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_api_endpoints(program_id, limit=100000)


def _technologies(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    asset_ids = {a["id"] for a in db.list_network_assets(program_id)}
    return [r for r in db.list_tech_assets() if r["asset_id"] in asset_ids]


def _apis(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_api_endpoints(program_id, limit=100000)


def _http(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_http_observations(program_id)


def _js(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_js_files(program_id, limit=100000)


def _access(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_access_tests(program_id)


def _auth(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_auth_flows(program_id, limit=100000)


def _vuln(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_vuln_candidates(program_id, limit=100000)


def _browser(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_browser_runs(program_id)


def _validate(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_validations(program_id)


def _parameters(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_parameter_intel(program_id, limit=100000)


def _deep_assessment(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    rows: list[dict] = []
    if hasattr(db, "list_trust_boundaries"):
        for b in db.list_trust_boundaries(program_id, limit=500):
            rows.append({
                "url": b.get("url"), "method": b.get("method"),
                "parameter": b.get("parameter"), "kind": b.get("kind"),
                "location": b.get("location"),
                "source_trust": b.get("source_trust"),
                "sink": b.get("sink"),
                "risk_points": b.get("risk_points"),
                "expected_defence": b.get("expected_defence"),
            })
    return rows


def _source_assessment(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    rows: list[dict] = []
    if hasattr(db, "list_source_sinks"):
        for s in db.list_source_sinks(program_id, limit=500):
            rows.append({
                "url": s.get("url"), "category": s.get("category"),
                "sink_kind": s.get("sink_kind"), "file": s.get("file"),
                "line": s.get("line"), "rule": s.get("rule"),
                "tainted": s.get("tainted"), "source": s.get("source"),
                "language": s.get("language"),
                "confidence": s.get("confidence"),
                "priority": s.get("priority"),
                "analyzer": s.get("analyzer"),
            })
    return rows


def _findings(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_findings(limit=100000, program_id=program_id)


def _evidence(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_evidence_records(program_id, limit=100000)


def _reports(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    return db.list_reports(limit=100000)


def _kb(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    from ..platform.intel import KBStore
    return KBStore.for_program(db, program_id).list(program_id=program_id)


def _settings(db, program_id: int, cfg: DashboardConfig) -> list[dict]:
    # Non-secret summary only — never render config secrets.
    return [{"page_size": cfg.page_size, "schema_version": _schema(db),
             "programs": len(db.list_programs()),
             "findings": len(db.list_findings(limit=100000))}]


def _schema(db) -> str:
    from ..core.db import SCHEMA_VERSION
    return SCHEMA_VERSION


_BUILDERS: dict[str, Callable[..., list[dict]]] = {
    "overview": _overview,
    "programs": _programs,
    "assets": _assets,
    "recon": _recon,
    "endpoints": _endpoints,
    "technologies": _technologies,
    "apis": _apis,
    "http": _http,
    "js": _js,
    "access": _access,
    "auth": _auth,
    "vuln": _vuln,
    "browser": _browser,
    "validate": _validate,
    "parameters": _parameters,
    "deep_assessment": _deep_assessment,
    "source_assessment": _source_assessment,
    "findings": _findings,
    "evidence": _evidence,
    "reports": _reports,
    "kb": _kb,
    "settings": _settings,
}


def index(role: str) -> list[dict]:
    """Navigation entries with an ``allowed`` flag for the given role."""
    from ..platform.auth import ROLES
    grants = set(ROLES.get(role, set()))
    out = []
    for name in PAGE_ORDER:
        title, perm = PAGES[name]
        allowed = "*" in grants or perm in grants
        out.append({"name": name, "title": title, "permission": perm,
                    "allowed": allowed})
    return out


def page(db, program_id: int, name: str, role: str,
         search: str | None = None, limit: int | None = None,
         offset: int = 0, config: DashboardConfig | None = None) -> dict:
    """Build a page read model, enforcing role-based access.

    Raises ``PermissionError`` when the role lacks the page permission and
    ``KeyError`` for an unknown page.
    """
    if name not in PAGES:
        raise KeyError(f"unknown dashboard page: {name}")
    from ..platform.auth import ROLES
    grants = set(ROLES.get(role, set()))
    _title, perm = PAGES[name]
    if not ("*" in grants or perm in grants):
        raise PermissionError(f"role '{role}' lacks '{perm}' for page '{name}'")

    cfg = config or DashboardConfig()  # type: ignore[call-arg]
    lim = limit or cfg.page_size
    rows = _BUILDERS[name](db, program_id, cfg)
    rows = _filter(rows, search)
    page_rows, total = _paginate(rows, lim, offset)
    return {"page": name, "title": PAGES[name][0], "program_id": program_id,
            "role": role, "search": search, "limit": lim, "offset": offset,
            "total": total, "rows": page_rows,
            "pages": index(role)}


def _cell(value: Any) -> str:
    if isinstance(value, (dict, list)):
        value = ", ".join(str(v) for v in (value if isinstance(value, list)
                                           else value.keys()))
    text = "" if value is None else str(value)
    return f"<td>{html.escape(text[:200])}</td>"


def render_page(db, program_id: int, name: str, role: str,
                search: str | None = None, limit: int | None = None,
                offset: int = 0, config: DashboardConfig | None = None) -> str:
    """Render one page as a self-contained HTML fragment (no external CDN)."""
    model = page(db, program_id, name, role, search=search, limit=limit,
                 offset=offset, config=config)
    nav = "".join(
        f'<a href="?page={p["name"]}">{html.escape(p["title"])}</a>'
        for p in model["pages"] if p["allowed"])
    rows = model["rows"]
    if rows:
        headers = list(rows[0].keys())
        head = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
        body = "".join(
            "<tr>" + "".join(_cell(r.get(h)) for h in headers) + "</tr>"
            for r in rows)
        table = f"<table><tr>{head}</tr>{body}</table>"
    else:
        table = '<p class="muted">No data.</p>'
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{html.escape(model['title'])}</title></head><body>"
        "<header>Subdomain Takeover Scanner</header>"
        f"<h1>{html.escape(model['title'])}</h1>"
        f"<nav>{nav}</nav>"
        f"<p class='muted'>{model['total']} row(s) · page {name} · "
        f"role {html.escape(role)}</p>{table}</body></html>")


def render(db, program_id: int = 1, role: str = "admin",
           config: DashboardConfig | None = None) -> str:
    """Render the overview landing page (entry point for ``serve``)."""
    return render_page(db, program_id, "overview", role, config=config)