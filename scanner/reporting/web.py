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
<a href="#asset-intel">Asset Intel</a>
<a href="#intelligence">Intelligence</a>
<a href="#network">Network</a>
<a href="#recon">Recon</a>
<a href="#domains">Domains</a>
<a href="#dns">DNS</a>
<a href="#certificates">Certificates</a>
<a href="#technologies">Technologies</a>
<a href="#applications">Applications</a>
<a href="#whois">WHOIS</a>
<a href="#email">Email</a>
<a href="#crawl">Crawl</a>
<a href="#web">Web</a>
<a href="#apis">APIs</a>
<a href="#javascript">JavaScript</a>
<a href="#timeline">Timeline</a>
<a href="#risk-ranking">Risk Ranking</a>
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

<section id="asset-intel"><h2>Asset Intelligence</h2>
<table><tr><th>ID</th><th>Asset</th><th>Type</th><th>Criticality</th><th>Owner</th><th>Status</th><th>Tags</th><th>Last Seen</th></tr>
{% for a in asset_intel_rows %}
<tr><td>{{ a.id }}</td><td>{{ a.value }}</td><td>{{ a.type }}</td>
<td>{{ a.criticality }}</td><td>{{ a.owner or "-" }}</td>
<td>{{ a.status }}</td><td>{{ a.tags | join(", ") }}</td>
<td>{{ a.last_seen }}</td></tr>{% endfor %}</table>
</section>

<section id="intelligence"><h2>Attack Surface Intelligence</h2>
<p class="muted">Source-attributed inventory, relationships, technologies, history, and risk ranking.</p>
<h3>Intelligence Graph</h3>
<div>{{ intel_graph_svg }}</div>
<h3>Targets</h3>
<table><tr><th>Program</th><th>Asset</th><th>Type</th><th>Owner</th><th>Criticality</th></tr>
{% for t in targets %}
<tr><td>{{ t.program_id }}</td><td>{{ t.value }}</td><td>{{ t.type }}</td>
<td>{{ t.owner or "-" }}</td><td>{{ t.criticality }}</td></tr>{% endfor %}</table>
</section>

<section id="network"><h2>Network Intelligence</h2>
<h3>Network Assets</h3>
<table><tr><th>Asset</th><th>Type</th><th>ASN</th><th>Organization</th><th>Cloud</th><th>CDN</th><th>Last Seen</th></tr>
{% for n in network_assets %}
<tr><td>{{ n.asset_value }}</td><td>{{ n.asset_type }}</td><td>{{ n.asn or "-" }}</td>
<td>{{ n.org or "-" }}</td><td>{{ n.cloud or "-" }}</td><td>{{ n.cdn or "-" }}</td>
<td>{{ n.last_seen }}</td></tr>{% endfor %}</table>
<h3>Discovered Services</h3>
<table><tr><th>Asset</th><th>IP</th><th>Port</th><th>Service</th><th>Category</th><th>Version</th><th>Risk</th></tr>
{% for s in network_services %}
<tr><td>{{ s.asset_value }}</td><td>{{ s.ip }}</td><td>{{ s.port }}/{{ s.protocol }}</td>
<td>{{ s.service }}</td><td>{{ s.category }}</td><td>{{ s.version or "-" }}</td>
<td>{{ s.risk_level }}</td></tr>{% endfor %}</table>
<h3>Network Exposures</h3>
<table><tr><th>Asset</th><th>Exposure</th><th>Severity</th><th>Score</th><th>Last Seen</th></tr>
{% for e in network_exposures %}
<tr><td>{{ e.asset_value }}</td><td>{{ e.exposure_type }}</td><td>{{ e.severity }}</td>
<td>{{ e.score }}</td><td>{{ e.last_seen }}</td></tr>{% endfor %}</table>
<h3>Open Ports</h3>
<table><tr><th>Asset</th><th>IP</th><th>Port</th><th>Service</th><th>Version</th><th>TLS</th><th>Banner</th></tr>
{% for p in port_rows %}
<tr><td>{{ p.asset_value }}</td><td>{{ p.ip }}</td><td>{{ p.port }}/{{ p.protocol }}</td>
<td>{{ p.service or "-" }}</td><td>{{ p.version or "-" }}</td>
<td>{{ "yes" if p.tls_enabled else "no" }}</td><td>{{ p.banner[:120] }}</td></tr>{% endfor %}</table>
<h3>Service Fingerprints</h3>
<table><tr><th>Asset</th><th>Port</th><th>Service</th><th>Version</th><th>Confidence</th></tr>
{% for s in service_rows %}
<tr><td>{{ s.asset_value }}</td><td>{{ s.port }}</td><td>{{ s.service or "-" }}</td>
<td>{{ s.version or "-" }}</td><td>{{ s.confidence }}</td></tr>{% endfor %}</table>
</section>

<section id="domains"><h2>Domains</h2>
<table><tr><th>Program</th><th>Domain</th><th>Owner</th><th>Criticality</th><th>Last Seen</th></tr>
{% for d in domains %}
<tr><td>{{ d.program_id }}</td><td>{{ d.value }}</td><td>{{ d.owner or "-" }}</td>
<td>{{ d.criticality }}</td><td>{{ d.last_seen }}</td></tr>{% endfor %}</table></section>

<section id="dns"><h2>DNS Records</h2>
<table><tr><th>Asset</th><th>Type</th><th>Name</th><th>Value</th><th>TTL</th><th>Source</th></tr>
{% for r in dns_rows %}
<tr><td>{{ r.asset }}</td><td>{{ r.record_type }}</td><td>{{ r.name }}</td>
<td>{{ r.value }}</td><td>{{ r.ttl }}</td><td>{{ r.source }}</td></tr>{% endfor %}</table></section>

<section id="certificates"><h2>Certificates</h2>
<table><tr><th>Asset</th><th>Subject</th><th>Issuer</th><th>Not After</th><th>SANs</th></tr>
{% for c in cert_rows %}
<tr><td>{{ c.asset }}</td><td>{{ c.subject }}</td><td>{{ c.issuer }}</td>
<td>{{ c.not_after }}</td><td>{{ c.sans | join(", ") }}</td></tr>{% endfor %}</table></section>

<section id="technologies"><h2>Technologies</h2>
<table><tr><th>Asset</th><th>Name</th><th>Category</th><th>Version</th><th>Method</th><th>Confidence</th></tr>
{% for t in tech_rows %}
<tr><td>{{ t.asset }}</td><td>{{ t.name }}</td><td>{{ t.category }}</td>
<td>{{ t.version or "-" }}</td><td>{{ t.method }}</td><td>{{ t.confidence }}</td></tr>{% endfor %}</table></section>

<section id="applications"><h2>Application Inventory</h2>
<table><tr><th>Asset</th><th>Name</th><th>Version</th><th>Category</th><th>Source</th><th>Confidence</th></tr>
{% for a in applications %}
<tr><td>{{ a.asset_value }}</td><td>{{ a.name }}</td><td>{{ a.version or "-" }}</td>
<td>{{ a.category }}</td><td>{{ a.source }}</td><td>{{ a.confidence }}</td></tr>{% endfor %}</table></section>

<section id="whois"><h2>Domain Registration</h2>
<table><tr><th>Domain</th><th>Registrar</th><th>Registrant</th><th>Country</th><th>Abuse</th><th>Nameservers</th><th>Fetched</th></tr>
{% for w in whois_rows %}
<tr><td>{{ w.domain }}</td><td>{{ w.registrar or "-" }}</td>
<td>{{ w.registrant_org or "-" }}</td><td>{{ w.registrant_country or "-" }}</td>
<td>{{ w.abuse_email or "-" }}</td><td>{{ w.nameservers | join(", ") }}</td>
<td>{{ w.fetched_at }}</td></tr>{% endfor %}</table></section>

<section id="email"><h2>Email Security Intelligence</h2>
<h3>Mail Infrastructure</h3>
<table><tr><th>Domain</th><th>Provider</th><th>Policy</th><th>MX</th><th>SPF</th><th>DMARC</th><th>DKIM</th><th>BIMI</th><th>Last Seen</th></tr>
{% for e in email_infrastructure %}
<tr><td>{{ e.domain }}</td><td>{{ e.provider or "-" }}</td><td>{{ e.policy or "-" }}</td>
<td>{{ e.mx | join(", ") }}</td><td>{{ "yes" if e.spf else "no" }}</td>
<td>{{ "yes" if e.dmarc else "no" }}</td><td>{{ e.dkim | length }}</td>
<td>{{ "yes" if e.bimi else "no" }}</td><td>{{ e.last_seen }}</td></tr>{% endfor %}</table>
<h3>Mail Security Findings</h3>
<table><tr><th>Domain</th><th>Check</th><th>Severity</th><th>Score</th><th>Last Seen</th></tr>
{% for f in email_findings %}
<tr><td>{{ f.domain }}</td><td>{{ f.check }}</td><td>{{ f.severity }}</td>
<td>{{ f.score }}</td><td>{{ f.last_seen }}</td></tr>{% endfor %}</table>
<h3>Domain Metadata</h3>
<table><tr><th>Domain</th><th>Registrar</th><th>Registrant</th><th>Country</th><th>ASN</th><th>Cloud</th><th>CDN</th></tr>
{% for m in domain_metadata %}
<tr><td>{{ m.domain }}</td><td>{{ m.registrar or "-" }}</td>
<td>{{ m.registrant_org or "-" }}</td><td>{{ m.country or "-" }}</td>
<td>{{ m.asn or "-" }}</td><td>{{ m.cloud or "-" }}</td><td>{{ m.cdn or "-" }}</td></tr>{% endfor %}</table>
<h3>WHOIS History</h3>
<table><tr><th>Domain</th><th>Registrar</th><th>Country</th><th>Nameservers</th><th>Observed</th></tr>
{% for h in whois_history %}
<tr><td>{{ h.domain }}</td><td>{{ h.registrar or "-" }}</td>
<td>{{ h.country or "-" }}</td><td>{{ h.nameservers | join(", ") }}</td>
<td>{{ h.observed_at }}</td></tr>{% endfor %}</table>
</section>

<section id="recon"><h2>Reconnaissance</h2>
<h3>Source Runs</h3>
<table><tr><th>ID</th><th>Kind</th><th>Query</th><th>Status</th><th>Results</th><th>Finished</th></tr>
{% for s in recon_sources %}
<tr><td>{{ s.id }}</td><td>{{ s.kind }}</td><td>{{ s.query }}</td>
<td>{{ s.status }}</td><td>{{ s.result_count }}</td>
<td>{{ s.finished_at or "-" }}</td></tr>{% endfor %}</table>
<h3>Assets</h3>
<table><tr><th>Asset</th><th>Source</th><th>Confidence</th></tr>
{% for r in recon_results %}
<tr><td>{{ r.asset_value }}</td><td>{{ r.source_id }}</td>
<td>{{ r.confidence }}</td></tr>{% endfor %}</table>
<h3>IP Assets</h3>
<table><tr><th>IP</th><th>ASN</th><th>Organization</th><th>Ports</th><th>Services</th><th>Source</th></tr>
{% for i in ip_assets %}
<tr><td>{{ i.ip }}</td><td>{{ i.asn or "-" }}</td><td>{{ i.org or "-" }}</td>
<td>{{ i.ports | join(", ") }}</td><td>{{ i.services | join(", ") }}</td>
<td>{{ i.source }}</td></tr>{% endfor %}</table>
<h3>Technology Hits</h3>
<table><tr><th>Asset</th><th>Technology</th><th>Version</th><th>Source</th><th>Confidence</th></tr>
{% for t in tech_hits %}
<tr><td>{{ t.asset_value }}</td><td>{{ t.technology }}</td>
<td>{{ t.version or "-" }}</td><td>{{ t.source }}</td>
<td>{{ t.confidence }}</td></tr>{% endfor %}</table>
</section>

<section id="crawl"><h2>Crawl Inventory</h2>
<h3>Jobs</h3>
<table><tr><th>ID</th><th>Seed</th><th>Status</th><th>Pages</th><th>URLs</th><th>Params</th><th>Forms</th><th>Finished</th></tr>
{% for j in crawl_jobs %}
<tr><td>{{ j.id }}</td><td>{{ j.seed }}</td><td>{{ j.status }}</td>
<td>{{ j.pages }}</td><td>{{ j.urls }}</td><td>{{ j.params }}</td>
<td>{{ j.forms }}</td><td>{{ j.finished_at or "-" }}</td></tr>{% endfor %}</table>
<h3>URLs</h3>
<table><tr><th>ID</th><th>Job</th><th>Depth</th><th>Priority</th><th>Status</th><th>URL</th><th>Error</th></tr>
{% for u in crawl_urls %}
<tr><td>{{ u.id }}</td><td>{{ u.job_id }}</td><td>{{ u.depth }}</td>
<td>{{ u.priority }}</td><td>{{ u.status }}</td><td>{{ u.url }}</td>
<td>{{ u.error or "-" }}</td></tr>{% endfor %}</table>
<h3>Parameters</h3>
<table><tr><th>URL ID</th><th>Location</th><th>Name</th></tr>
{% for p in crawl_params %}
<tr><td>{{ p.url_id }}</td><td>{{ p.location }}</td><td>{{ p.name }}</td></tr>{% endfor %}</table>
<h3>Forms</h3>
<table><tr><th>URL ID</th><th>Method</th><th>Action</th><th>Fields</th></tr>
{% for f in crawl_forms %}
<tr><td>{{ f.url_id }}</td><td>{{ f.method }}</td><td>{{ f.action }}</td>
<td>{{ f.fields | length }}</td></tr>{% endfor %}</table>
<h3>Crawler Intelligence</h3>
<p class="muted">API endpoints: {{ api_endpoints | length }} ·
JavaScript files: {{ js_files | length }} ·
Technologies: {{ tech_hits | length }}</p>
</section>

<section id="web"><h2>Web Intelligence</h2>
<h3>Robots Entries</h3>
<table><tr><th>Asset</th><th>Type</th><th>Path</th><th>Description</th></tr>
{% for r in robots_entries %}
<tr><td>{{ r.asset_value }}</td><td>{{ r.entry_type }}</td><td>{{ r.path }}</td>
<td>{{ r.description or "-" }}</td></tr>{% endfor %}</table>
<h3>Sitemap URLs</h3>
<table><tr><th>Asset</th><th>URL</th><th>Priority</th><th>Last Modified</th><th>Change</th></tr>
{% for u in sitemap_urls %}
<tr><td>{{ u.asset_value }}</td><td>{{ u.url }}</td><td>{{ u.priority or "-" }}</td>
<td>{{ u.lastmod or "-" }}</td><td>{{ u.change_type }}</td></tr>{% endfor %}</table>
<h3>Parameters</h3>
<table><tr><th>Asset</th><th>Method</th><th>Name</th><th>Class</th><th>Location</th></tr>
{% for p in web_parameters %}
<tr><td>{{ p.asset_value }}</td><td>{{ p.method }}</td><td>{{ p.name }}</td>
<td>{{ p.parameter_type }}</td><td>{{ p.location }}</td></tr>{% endfor %}</table>
<h3>Favicon Fingerprints</h3>
<table><tr><th>Asset</th><th>SHA256</th><th>Size</th><th>Technology</th><th>Related Domains</th></tr>
{% for f in favicon_fingerprints %}
<tr><td>{{ f.asset_value }}</td><td>{{ f.sha256[:16] }}</td><td>{{ f.size }}</td>
<td>{{ f.technology | join(", ") }}</td><td>{{ f.related_domains | join(", ") }}</td></tr>{% endfor %}</table>
<h3>Technology Stack</h3>
<table><tr><th>Asset</th><th>Name</th><th>Category</th><th>Version</th><th>Confidence</th></tr>
{% for t in technology_stacks %}
<tr><td>{{ t.asset_value }}</td><td>{{ t.name }}</td><td>{{ t.category }}</td>
<td>{{ t.version or "-" }}</td><td>{{ t.confidence }}</td></tr>{% endfor %}</table>
</section>

<section id="apis"><h2>API Endpoints</h2>
<table><tr><th>Method</th><th>Path</th><th>Auth</th><th>Source</th></tr>
{% for a in api_endpoints %}
<tr><td>{{ a.method }}</td><td>{{ a.path }}</td><td>{{ a.auth or "-" }}</td>
<td>{{ a.source }}</td></tr>{% endfor %}</table></section>

<section id="javascript"><h2>JavaScript Findings</h2>
<table><tr><th>URL</th><th>Size</th><th>Endpoints</th><th>Secrets</th><th>Libraries</th></tr>
{% for j in js_files %}
<tr><td>{{ j.url }}</td><td>{{ j.size }}</td><td>{{ j.endpoints | length }}</td>
<td>{{ j.secrets | length }}</td><td>{{ j.libraries | join(", ") }}</td></tr>{% endfor %}</table></section>

<section id="timeline"><h2>Intelligence Timeline</h2>
<table><tr><th>Created</th><th>Asset</th><th>Event</th><th>Old</th><th>New</th><th>Source</th></tr>
{% for t in timeline %}
<tr><td>{{ t.created_at }}</td><td>{{ t.asset_value }}</td><td>{{ t.event }}</td>
<td>{{ t.old_value or "-" }}</td><td>{{ t.new_value or "-" }}</td><td>{{ t.source }}</td></tr>{% endfor %}</table></section>

<section id="risk-ranking"><h2>Risk Ranking</h2>
<table><tr><th>Asset</th><th>Total</th><th>Exposure</th><th>Tech Risk</th><th>Importance</th><th>Auth</th><th>Sensitivity</th><th>Reasons</th></tr>
{% for s in scores %}
<tr><td>{{ s.asset_value }}</td><td>{{ s.total }}</td><td>{{ s.exposure }}</td>
<td>{{ s.tech_risk }}</td><td>{{ s.importance }}</td><td>{{ s.auth_presence }}</td>
<td>{{ s.sensitivity }}</td><td>{{ s.reasons | join(", ") }}</td></tr>{% endfor %}</table></section>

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


def _intel_graph_svg(relations: list[dict]) -> str:
    nodes: dict[str, dict] = {}
    edges = []
    for r in relations[:80]:
        for typ, val in ((r["src_type"], r["src_value"]),
                         (r["dst_type"], r["dst_value"])):
            nodes.setdefault(val, {"type": typ})
        edges.append((r["src_value"], r["dst_value"], r["relation"]))
    if not nodes:
        return '<p class="muted">No relationships.</p>'
    values = list(nodes)[:24]
    pos = {}
    for i, val in enumerate(values):
        pos[val] = (40 + (i % 6) * 90, 40 + (i // 6) * 70)
    lines = []
    for a, b, rel in edges:
        if a in pos and b in pos:
            x1, y1 = pos[a]
            x2, y2 = pos[b]
            lines.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                         f'stroke="#30363d" stroke-width="1"><title>'
                         f'{html.escape(rel)}</title></line>')
    circles = []
    for val, (x, y) in pos.items():
        circles.append(
            f'<circle cx="{x}" cy="{y}" r="14" fill="#2f81f7">'
            f'<title>{html.escape(val)} ({html.escape(nodes[val]["type"])})</title>'
            f'</circle><text x="{x}" y="{y+3}" text-anchor="middle" '
            f'font-size="8" fill="#fff">{html.escape(val[:8])}</text>')
    return (f'<svg width="620" height="260" viewBox="0 0 620 260">'
            f'{"".join(lines)}{"".join(circles)}</svg>')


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
    domains = []
    network_assets = []
    network_services = []
    network_exposures = []
    port_rows = []
    service_rows = []
    network_timeline = []
    dns_rows = []
    cert_rows = []
    tech_rows = []
    applications = []
    whois_rows = []
    email_infrastructure = []
    email_findings = []
    domain_metadata = []
    whois_history = []
    crawl_jobs = []
    crawl_urls = []
    crawl_params = []
    crawl_forms = []
    recon_sources = []
    recon_results = []
    ip_assets = []
    tech_hits = []
    robots_entries = []
    sitemap_urls = []
    web_parameters = []
    favicon_fingerprints = []
    technology_stacks = []
    api_endpoints = []
    js_files = []
    relations = []
    timeline = []
    scores = []
    asset_intel_rows = []
    programs = db.list_programs()
    for p in programs:
        pid = p["id"]
        for t in db.list_targets(pid, limit=50):
            t["program_id"] = pid
            targets.append(t)
            if t["type"] == "domain":
                domains.append(t)
            asset = t["value"]
            for r in db.list_dns(asset, limit=20):
                dns_rows.append({**r, "asset": asset})
            for c in db.list_certs(asset, limit=10):
                cert_rows.append({**c, "asset": asset})
            for tech in db.list_tech(asset, limit=20):
                tech_rows.append({**tech, "asset": asset})
        applications.extend(db.list_applications(pid, limit=100))
        whois_rows.extend(db.list_whois(pid, limit=100))
        email_infrastructure.extend(db.list_email_infrastructure(pid, limit=100))
        email_findings.extend(db.list_mail_security_findings(pid, limit=200))
        domain_metadata.extend(db.list_domain_metadata(pid, limit=100))
        whois_history.extend(db.list_whois_history(pid, limit=100))
        crawl_jobs.extend(db.list_crawl_jobs(pid, limit=50))
        crawl_urls.extend(db.list_crawl_urls(pid, limit=200))
        crawl_params.extend(db.list_crawl_params(pid, limit=300))
        crawl_forms.extend(db.list_crawl_forms(pid, limit=200))
        recon_sources.extend(db.list_recon_sources(pid, limit=50))
        recon_results.extend(db.list_recon_results(pid, limit=300))
        ip_assets.extend(db.list_ip_assets(pid, limit=100))
        tech_hits.extend(db.list_tech_hits(pid, limit=300))
        robots_entries.extend(db.list_robots_entries(pid, limit=200))
        sitemap_urls.extend(db.list_sitemap_urls(pid, limit=300))
        web_parameters.extend(db.list_web_parameters(pid, limit=300))
        favicon_fingerprints.extend(db.list_favicon_fingerprints(pid, limit=100))
        technology_stacks.extend(db.list_technology_stacks(pid, limit=300))
        network_assets.extend(db.list_network_assets(pid, limit=100))
        network_services.extend(db.list_network_services(pid, limit=200))
        network_exposures.extend(db.list_network_exposures(pid, limit=200))
        port_rows.extend(db.list_port_observations(pid, limit=200))
        service_rows.extend(db.list_service_fingerprints(pid, limit=200))
        network_timeline.extend(db.list_network_timeline(pid, limit=100))
        api_endpoints.extend(db.list_api_endpoints(pid, limit=100))
        js_files.extend(db.list_js_files(pid, limit=100))
        relations.extend(db.list_relations(pid, limit=200))
        timeline.extend(db.list_timeline(pid, limit=100))
        scores.extend(db.list_scores(pid, limit=100))
        tags = db.list_asset_tags(pid, limit=1000)
        for target in db.list_targets(pid, limit=500):
            asset_intel_rows.append({**target, "tags": [
                t["tag"] for t in tags if t["asset_value"] == target["value"]]})
    targets = targets[:100]
    domains = domains[:100]
    dns_rows = dns_rows[:200]
    cert_rows = cert_rows[:100]
    tech_rows = tech_rows[:200]
    applications = applications[:100]
    whois_rows = whois_rows[:100]
    email_infrastructure = email_infrastructure[:100]
    email_findings = email_findings[:200]
    domain_metadata = domain_metadata[:100]
    whois_history = whois_history[:100]
    crawl_jobs = crawl_jobs[:50]
    crawl_urls = crawl_urls[:200]
    crawl_params = crawl_params[:300]
    crawl_forms = crawl_forms[:200]
    recon_sources = recon_sources[:50]
    recon_results = recon_results[:300]
    ip_assets = ip_assets[:100]
    tech_hits = tech_hits[:300]
    robots_entries = robots_entries[:200]
    sitemap_urls = sitemap_urls[:300]
    web_parameters = web_parameters[:300]
    favicon_fingerprints = favicon_fingerprints[:100]
    technology_stacks = technology_stacks[:300]
    network_assets = network_assets[:100]
    network_services = network_services[:200]
    network_exposures = network_exposures[:200]
    port_rows = port_rows[:200]
    service_rows = service_rows[:200]
    network_timeline = network_timeline[:100]
    api_endpoints = api_endpoints[:200]
    js_files = js_files[:100]
    relations = relations[:300]
    timeline = timeline[:200]
    scores = scores[:100]
    asset_intel_rows = asset_intel_rows[:500]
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
        intel_graph_svg=Markup(_intel_graph_svg(relations)),
        findings=findings, scans=scans, assets=assets, reports=reports, users=users,
        asset_intel_rows=asset_intel_rows,
        targets=targets, domains=domains, dns_rows=dns_rows, cert_rows=cert_rows,
        network_assets=network_assets, network_services=network_services,
        network_exposures=network_exposures, port_rows=port_rows,
        service_rows=service_rows, network_timeline=network_timeline,
        tech_rows=tech_rows, applications=applications, whois_rows=whois_rows,
        email_infrastructure=email_infrastructure,
        email_findings=email_findings, domain_metadata=domain_metadata,
        whois_history=whois_history, api_endpoints=api_endpoints,
        crawl_jobs=crawl_jobs, crawl_urls=crawl_urls,
        crawl_params=crawl_params, crawl_forms=crawl_forms,
        recon_sources=recon_sources, recon_results=recon_results,
        ip_assets=ip_assets, tech_hits=tech_hits,
        robots_entries=robots_entries, sitemap_urls=sitemap_urls,
        web_parameters=web_parameters,
        favicon_fingerprints=favicon_fingerprints,
        technology_stacks=technology_stacks,
        js_files=js_files, relations=relations, timeline=timeline, scores=scores,
        workflows=workflows,
        security_modules=security_modules, security_runs=security_runs,
        security_findings=security_findings, security_evidence=security_evidence,
        roles={k: sorted(v) for k, v in ROLES.items()},
        settings_json=json.dumps(stats, indent=2))


def save(db, path: str) -> str:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(db), encoding="utf-8")
    return str(p)