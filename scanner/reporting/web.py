"""Web dashboard — self-hosted (no external CDN) security management interface.

Renders a single-file HTML dashboard with inline SVG charts and sections for
overview, findings, scans, assets, reports, users, roles, and settings. No external
network dependencies, suitable for air-gapped enterprise deployment.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

DASH_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Takeover Scanner — Security Dashboard</title>
<style>
:root{--bg:#0f1419;--panel:#1a2129;--fg:#e6edf3;--mut:#8b949e;--line:#30363d;
--crit:#7c0000;--high:#b00020;--med:#b06f00;--low:#3fb950;--accent:#2f81f7}
[data-theme="light"]{--bg:#f6f8fa;--panel:#fff;--fg:#1f2328;--mut:#57606a;
--line:#d0d7de;--crit:#7c0000;--high:#b00020;--med:#b06f00;--low:#1a7f37;--accent:#0969da}
*{box-sizing:border-box}
body{font-family:system-ui,Segoe UI,Arial;margin:0;background:var(--bg);color:var(--fg)}
header{background:var(--panel);padding:1rem 2rem;border-bottom:1px solid var(--line)}
header h1{margin:0;font-size:1.25rem}
nav{display:flex;gap:.5rem;padding:.5rem 2rem;background:var(--panel);flex-wrap:wrap}
nav a{color:var(--mut);text-decoration:none;padding:.35rem .7rem;border-radius:6px}
nav a.active,nv a:hover{background:var(--accent);color:#fff}
main{padding:1.5rem 2rem}
.cards{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:1rem 1.4rem;min-width:120px}
.card b{font-size:1.8rem;display:block}
.row{display:flex;gap:1.5rem;flex-wrap:wrap}
.row>div{flex:1;min-width:320px;background:var(--panel);border:1px solid var(--line);
border-radius:10px;padding:1rem}
table{border-collapse:collapse;width:100%;margin:1rem 0;background:var(--panel)}
th,td{border:1px solid var(--line);padding:6px 8px;font-size:14px;text-align:left}
th{background:#222b36}
.crit{color:var(--crit);font-weight:bold}.high{color:var(--high)}.med{color:var(--med)}.low{color:var(--low)}
.badge{padding:1px 6px;border-radius:6px;font-size:12px;background:#222b36}
section{margin:2rem 0}
h2{border-bottom:1px solid var(--line);padding-bottom:.3rem}
.muted{color:var(--mut)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:1rem;margin:1rem 0}
.widget{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:1rem;cursor:grab}
.widget h3{margin:.2rem 0}
.heat{display:grid;grid-template-columns:repeat(5,1fr);gap:4px;margin:1rem 0}
.heat div{height:34px;border-radius:4px;display:flex;align-items:center;justify-content:center;font-size:12px;color:#fff}
.saved{margin:.5rem 0}.saved input{background:var(--panel);border:1px solid var(--line);color:var(--fg);padding:.4rem;border-radius:6px}
.saved button{background:var(--accent);color:#fff;border:0;padding:.4rem .7rem;border-radius:6px;cursor:pointer}
</style></head><body data-theme="dark">
<header><h1>Subdomain Takeover — Security Dashboard</h1>
<p class="muted">Generated {{ generated }}</p>
<button onclick="var t=document.body.getAttribute('data-theme')==='dark'?'light':'dark';document.body.setAttribute('data-theme',t);localStorage.setItem('theme',t)" style="float:right;background:var(--accent);color:#fff;border:0;padding:.4rem .8rem;border-radius:6px;cursor:pointer">Theme</button>
</header>
<nav>
<a href="#overview" class="active">Overview</a>
<a href="#intelligence">Intelligence</a>
<a href="#workflows">Workflows</a>
<a href="#security">Security Checks</a>
<a href="#findings">Findings</a>
<a href="#scans">Scans</a>
<a href="#assets">Assets</a>
<a href="#reports">Reports</a>
<a href="#users">Users</a>
<a href="#roles">Roles</a>
<a href="#settings">Settings</a>
</nav>
<main>
<section id="overview">
<div class="cards">
<div class="card"><b>{{ stats.domains }}</b>Domains</div>
<div class="card"><b>{{ stats.subdomains }}</b>Subdomains</div>
<div class="card"><b>{{ stats.scans }}</b>Scans</div>
<div class="card"><b>{{ stats.confirmed }}</b>Confirmed</div>
<div class="card"><b>{{ stats.users }}</b>Users</div>
</div>
<div class="row">
<div><h3>Severity (sevChart)</h3>{{ sev_svg }}</div>
<div><h3>Providers (provChart)</h3>{{ prov_svg }}</div>
</div>
<div class="grid">
<div class="widget" draggable="true"><h3>Confirmed</h3><b>{{ stats.confirmed }}</b></div>
<div class="widget" draggable="true"><h3>Critical/High</h3><b>{{ stats.critical_high }}</b></div>
<div class="widget" draggable="true"><h3>Assets</h3><b>{{ stats.subdomains }}</b></div>
<div class="widget" draggable="true"><h3>Scans</h3><b>{{ stats.scans }}</b></div>
</div>
<h3>Risk Heatmap</h3>
<div class="heat">{{ heat_html }}</div>
<h3>Attack Surface Graph</h3>
<div>{{ graph_svg }}</div>
<div class="saved">
<h3>Saved Searches</h3>
<input id="q" placeholder="filter findings (e.g. high)"><button onclick="saveSearch()">Save</button>
<div id="savedList"></div>
</div>
</section>

<section id="intelligence"><h2>Attack Surface Intelligence</h2>
<table><tr><th>Program</th><th>Asset</th><th>Type</th><th>Owner</th><th>Criticality</th></tr>
{% for t in targets %}
<tr><td>{{ t.program_id }}</td><td>{{ t.value }}</td><td>{{ t.type }}</td>
<td>{{ t.owner or "-" }}</td><td>{{ t.criticality }}</td></tr>{% endfor %}</table></section>

<section id="workflows"><h2>Workflow Modules</h2>
<table><tr><th>Program</th><th>Root</th><th>Module</th><th>Status</th><th>Updated</th></tr>
{% for w in workflows %}
<tr><td>{{ w.program_id }}</td><td>{{ w.root }}</td><td>{{ w.module }}</td>
<td>{{ w.status }}</td><td>{{ w.updated_at }}</td></tr>{% endfor %}</table></section>

<section id="security"><h2>Security Checks V2</h2>
<h3>Available Modules</h3>
<table><tr><th>Module</th><th>Version</th><th>Risk</th><th>Description</th></tr>
{% for m in security_modules %}
<tr><td>{{ m.name }}</td><td>{{ m.version }}</td><td>{{ m.risk_category }}</td>
<td>{{ m.description }}</td></tr>{% endfor %}</table>
<h3>Recent Runs</h3>
<table><tr><th>Check</th><th>Asset</th><th>Status</th><th>Progress</th><th>Started</th></tr>
{% for r in security_runs %}
<tr><td>{{ r.check_name }}</td><td>{{ r.asset }}</td><td>{{ r.status }}</td>
<td>{{ r.progress }}</td><td>{{ r.started_at }}</td></tr>{% endfor %}</table>
<h3>Findings and Evidence</h3>
<table><tr><th>Check</th><th>Asset</th><th>Finding</th><th>Severity</th></tr>
{% for f in security_findings %}
<tr><td>{{ f.check_name }}</td><td>{{ f.asset }}</td><td>{{ f.title }}</td>
<td>{{ f.severity }}</td></tr>{% endfor %}</table>
</section>

<section id="findings"><h2>Recent Findings</h2>
<table><tr><th>Subdomain</th><th>Service</th><th>Status</th><th>Severity</th>
<th>Workflow</th><th>Assignee</th></tr>
{% for f in findings %}
<tr><td>{{ f.subdomain }}</td><td>{{ f.service }}</td><td>{{ f.status }}</td>
<td class="{{ f.severity }}">{{ f.severity }}</td><td>{{ f.workflow_status }}</td>
<td>{{ f.assignee or "-" }}</td></tr>{% endfor %}</table></section>

<section id="scans"><h2>Scans</h2>
<table><tr><th>ID</th><th>Domain</th><th>Total</th><th>Confirmed</th>
<th>Manual</th><th>Elapsed</th></tr>
{% for s in scans %}
<tr><td>{{ s.id }}</td><td>{{ s.domain_id }}</td><td>{{ s.total }}</td>
<td>{{ s.confirmed }}</td><td>{{ s.manual }}</td><td>{{ s.elapsed }}</td></tr>{% endfor %}
</table></section>

<section id="assets"><h2>Assets</h2>
<table><tr><th>Host</th><th>Service</th><th>Status</th><th>Severity</th></tr>
{% for a in assets %}
<tr><td>{{ a.host }}</td><td>{{ a.service }}</td><td>{{ a.status }}</td>
<td class="{{ a.severity }}">{{ a.severity }}</td></tr>{% endfor %}</table></section>

<section id="reports"><h2>Reports</h2>
<table><tr><th>ID</th><th>Scan</th><th>Format</th><th>Path</th></tr>
{% for r in reports %}
<tr><td>{{ r.id }}</td><td>{{ r.scan_id }}</td><td>{{ r.format }}</td>
<td>{{ r.path }}</td></tr>{% endfor %}</table></section>

<section id="users"><h2>Users</h2>
<table><tr><th>ID</th><th>Username</th><th>Role</th><th>2FA</th></tr>
{% for u in users %}
<tr><td>{{ u.id }}</td><td>{{ u.username }}</td><td>{{ u.role }}</td>
<td>{{ "yes" if u.totp_enabled else "no" }}</td></tr>{% endfor %}</table></section>

<section id="roles"><h2>Roles &amp; Permissions</h2>
<table><tr><th>Role</th><th>Permissions</th></tr>
{% for role, perms in roles.items() %}
<tr><td>{{ role }}</td><td>{{ perms | join(", ") }}</td></tr>{% endfor %}</table></section>

<section id="settings"><h2>Settings</h2>
<pre>{{ settings_json }}</pre></section>
</main>
<canvas id="sevChart" hidden></canvas><canvas id="provChart" hidden></canvas>
<script>
function saveSearch(){var q=document.getElementById('q').value;if(!q)return;var a=JSON.parse(localStorage.getItem('searches')||'[]');a.push(q);localStorage.setItem('searches',JSON.stringify(a));renderSaved();}
function renderSaved(){var a=JSON.parse(localStorage.getItem('searches')||'[]');document.getElementById('savedList').innerHTML=a.map(function(s){return '<div class=badge>'+s+'</div>'}).join(' ');}
function applyTheme(){var t=localStorage.getItem('theme');if(t)document.body.setAttribute('data-theme',t);}
applyTheme();renderSaved();
</script>
</body></html>
"""


def _bar_svg(pairs: list[tuple[str, int]], color: str = "#2f81f7") -> str:
    if not pairs:
        return '<p class="muted">No data.</p>'
    pairs = pairs[:10]
    maxv = max(v for _, v in pairs) or 1
    rows = []
    for label, val in pairs:
        w = int(220 * val / maxv)
        rows.append(
            f'<div style="margin:3px 0"><span class="muted">{html.escape(label)}</span>'
            f'<div style="display:inline-block;height:14px;width:{w}px;background:{color};'
            f'border-radius:3px;vertical-align:middle"></div> {val}</div>')
    return "".join(rows)


def _donut_svg(pairs: list[tuple[str, int]]) -> str:
    if not pairs:
        return '<p class="muted">No data.</p>'
    import math
    total = sum(v for _, v in pairs) or 1
    palette = ["#7c0000", "#b00020", "#b06f00", "#3fb950", "#2f81f7"]
    r, cx, cy = 60, 80, 80
    start = -90.0
    segs = []
    for i, (label, val) in enumerate(pairs):
        frac = val / total
        end = start + frac * 360
        color = palette[i % len(palette)]
        large = 1 if (end - start) > 180 else 0
        x1 = cx + r * math.cos(math.radians(start))
        y1 = cy + r * math.sin(math.radians(start))
        x2 = cx + r * math.cos(math.radians(end))
        y2 = cy + r * math.sin(math.radians(end))
        segs.append(f'<path d="M{cx},{cy} L{x1:.1f},{y1:.1f} '
                    f'A{r},{r} 0 {large} 1 {x2:.1f},{y2:.1f} Z" '
                    f'fill="{color}"><title>{html.escape(label)}: {val}</title></path>')
        start = end
    legend = "".join(f'<span style="margin-right:10px">{html.escape(l)}: {v}</span>'
                     for l, v in pairs)
    return f'<svg width="160" height="160" viewBox="0 0 160 160">{"".join(segs)}</svg>' \
           f'<div class="muted">{legend}</div>'


def _heat_html(severity: dict) -> str:
    order = ["critical", "high", "medium", "low", "informational"]
    colors = {"critical": "#7c0000", "high": "#b00020",
              "medium": "#b06f00", "low": "#3fb950",
              "informational": "#2f81f7"}
    cells = []
    for sev in order:
        n = severity.get(sev, 0)
        cells.append(f'<div style="background:{colors[sev]}">{sev[:4]} {n}</div>')
    return "".join(cells)


def _graph_svg(findings: list[dict]) -> str:
    nodes = []
    for i, f in enumerate(findings[:12]):
        x = 40 + (i % 4) * 120
        y = 40 + (i // 4) * 80
        color = "#2f81f7"
        nodes.append(
            f'<circle cx="{x}" cy="{y}" r="18" fill="{color}">'
            f'<title>{html.escape(f.get("subdomain", ""))}</title></circle>'
            f'<text x="{x}" y="{y+4}" text-anchor="middle" font-size="9" '
            f'fill="#fff">{html.escape((f.get("service") or "?")[:6])}</text>')
    return (f'<svg width="520" height="260" viewBox="0 0 520 260">'
            f'{"".join(nodes)}</svg>')


def render(db) -> str:
    from jinja2 import Template
    from markupsafe import Markup
    from ..platform.auth import ROLES
    stats = db.stats()
    severity = db.severity_distribution()
    providers = db.provider_distribution()
    findings = db.list_findings(50)
    scans = db.list_scans(20)
    assets = db.list_subdomains(limit=50)
    reports = db.list_reports(20)
    users = db.list_users()
    targets = []
    for p in db.list_programs():
        targets.extend(db.list_targets(p["id"], limit=50))
    targets = targets[:100]
    workflows = db.workflow_states()
    security_modules = db.list_security_checks()
    security_runs = db.list_security_runs(limit=50)
    security_findings = db.list_security_findings(limit=50)
    security_evidence = db.list_security_evidence(limit=50)
    sev_pairs = sorted(severity.items(), key=lambda x: -x[1])
    prov_pairs = sorted(providers.items(), key=lambda x: -x[1])
    stats = dict(stats)
    stats["critical_high"] = severity.get("critical", 0) + severity.get("high", 0)
    return Template(DASH_TEMPLATE, autoescape=True).render(
        generated=datetime.now(timezone.utc).isoformat(), stats=stats,
        sev_svg=Markup(_donut_svg(sev_pairs)),
        prov_svg=Markup(_bar_svg(prov_pairs)),
        heat_html=Markup(_heat_html(severity)),
        graph_svg=Markup(_graph_svg(findings)),
        findings=findings, scans=scans, assets=assets, reports=reports, users=users,
        targets=targets, workflows=workflows,
        security_modules=security_modules, security_runs=security_runs,
        security_findings=security_findings, security_evidence=security_evidence,
        roles={k: sorted(v) for k, v in ROLES.items()},
        settings_json=json.dumps(stats, indent=2))


def save(db, path: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(db), encoding="utf-8")
    return str(p)