#!/usr/bin/env python3
"""Emit Burp-Suite-style drawio maps, one page per functional module.

Reads nothing at runtime: the module/command/route/entity data below was
transcribed from the repository (docs/*.md, scanner/main.py, scanner/platform/api.py,
scanner/core/db.py, scanner/core/config.py, scanner/gui/workspace.py).
"""
from __future__ import annotations

import html
import os

OUT = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- palette
BURP = "#FF6633"
BURP_DARK = "#B34400"
DARK = "#2E2E2E"
TAB_OFF_BG = "#3C3C3C"
INK = "#1F1F1F"
GREY = "#C8C8C8"
SOFT = "#F7F7F7"

ST = {
    "hdr": "rounded=0;whiteSpace=wrap;html=1;fillColor=#2E2E2E;strokeColor=none;"
           "fontColor=#FFFFFF;fontSize=19;fontStyle=1;align=left;spacingLeft=16;",
    "sub": "text;html=1;align=right;verticalAlign=middle;fontColor=#B0B0B0;fontSize=10;",
    "tab_on": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FF6633;strokeColor=#B34400;"
              "fontColor=#FFFFFF;fontSize=9;fontStyle=1;",
    "tab_off": "rounded=0;whiteSpace=wrap;html=1;fillColor=#3C3C3C;strokeColor=#262626;"
               "fontColor=#C9C9C9;fontSize=9;",
    "pane": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=#C8C8C8;",
    "card_h": "rounded=0;whiteSpace=wrap;html=1;fillColor=#4A4A4A;strokeColor=none;"
              "fontColor=#FFFFFF;fontSize=11;fontStyle=1;align=left;spacingLeft=8;",
    "body": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=#DDDDDD;"
            "align=left;verticalAlign=top;spacingLeft=8;spacingTop=5;fontSize=10;"
            "fontColor=#1F1F1F;",
    "body_accent": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FFF6F1;strokeColor=#F0C3AC;"
                   "align=left;verticalAlign=top;spacingLeft=8;spacingTop=5;fontSize=10;"
                   "fontColor=#1F1F1F;",
    "side_h": "rounded=0;whiteSpace=wrap;html=1;fillColor=#2E2E2E;strokeColor=none;"
              "fontColor=#FFFFFF;fontSize=10;fontStyle=1;align=left;spacingLeft=8;",
    "side": "rounded=0;whiteSpace=wrap;html=1;fillColor=#F2F2F2;strokeColor=#D8D8D8;"
            "align=left;verticalAlign=top;spacingLeft=8;spacingTop=4;fontSize=10;",
    "side_on": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FFE4D6;strokeColor=#FF6633;"
               "fontColor=#8A3200;fontSize=10;fontStyle=1;align=left;spacingLeft=8;spacingTop=4;",
    "console": "rounded=0;html=1;fillColor=#1E1E1E;strokeColor=#000000;fontColor=#9AE6A0;"
               "align=left;verticalAlign=top;spacingLeft=10;spacingTop=6;fontSize=9;"
               "fontFamily=Courier New;",
    "flow": "rounded=1;whiteSpace=wrap;html=1;fillColor=#FFF3EC;strokeColor=#FF6633;"
            "fontSize=10;fontColor=#1F1F1F;",
    "flow_io": "rounded=1;whiteSpace=wrap;html=1;fillColor=#2E2E2E;strokeColor=#2E2E2E;"
               "fontColor=#FFFFFF;fontSize=10;",
    "flow_ctl": "rounded=1;whiteSpace=wrap;html=1;fillColor=#FFFFFF;strokeColor=#9A9A9A;"
                "dashed=1;fontSize=10;",
    "edge": "edgeStyle=orthogonalEdgeStyle;rounded=1;html=1;strokeColor=#FF6633;"
            "strokeWidth=2;endArrow=block;endFill=1;",
    "legend": "rounded=0;whiteSpace=wrap;html=1;fillColor=#FAFAFA;strokeColor=#DDDDDD;"
              "align=left;verticalAlign=top;spacingLeft=8;spacingTop=4;fontSize=9;",
}

TABS = [
    "Overview", "Dashboard", "Programs", "Scope", "Assets", "Recon", "Crawler",
    "HTTP", "JavaScript", "APIs", "Access", "Auth", "Vuln Research", "Browser",
    "Validation", "Findings", "Evidence", "Reports", "Tech Intel", "Knowledge",
    "Automation", "Analytics", "Quality", "Attack Surface", "Network", "Email",
    "Takeover", "Platform", "CLI", "Settings", "Deployment",
]


def esc(value: str) -> str:
    # escape first, then emit the *escaped* break so the XML stays well-formed;
    # drawio receives "<br>" after XML unescaping and renders it (html=1).
    return html.escape(value, quote=True).replace("\n", "&lt;br&gt;")


def bullets(items: list[str]) -> str:
    return "\n".join("\u2022 " + i for i in items)


def codeblock(items: list[str]) -> str:
    return "\n".join(items)


class Canvas:
    def __init__(self, name: str):
        self.name = name
        self.cells: list[str] = []
        self.n = 1

    def nid(self, prefix="c"):
        self.n += 1
        return f"{prefix}{self.n}"

    def box(self, value, x, y, w, h, style, nid=None):
        i = nid or self.nid()
        self.cells.append(
            f'<mxCell id="{i}" value="{esc(value)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
        return i

    def edge(self, src, dst, label="", style=None):
        i = self.nid("e")
        self.cells.append(
            f'<mxCell id="{i}" value="{esc(label)}" style="{style or ST["edge"]}" edge="1" '
            f'parent="1" source="{src}" target="{dst}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>')
        return i

    def xml(self, width, height) -> str:
        body = "\n        ".join(self.cells)
        return (
            '<mxfile host="app.diagrams.net" type="device">\n'
            f'  <diagram id="{self.name}" name="{esc(self.name)}">\n'
            f'    <mxGraphModel dx="1400" dy="900" grid="0" gridSize="10" guides="1" '
            f'tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" '
            f'pageWidth="{width}" pageHeight="{height}" math="0" shadow="0">\n'
            '      <root>\n'
            '        <mxCell id="0"/>\n'
            '        <mxCell id="1" parent="0"/>\n'
            f'        {body}\n'
            '      </root>\n'
            '    </mxGraphModel>\n'
            '  </diagram>\n'
            '</mxfile>\n')


LINE_H = 14
TAB_W = 106
TAB_H = 22
PAD = 16


def card_cols(cv: Canvas, cards, x, y, col_w, col_gap, gap, n=3):
    """Lay cards into the shortest of N columns. Returns the bottom-most y."""
    heights = [y] * n
    cpl = max(18, int((col_w - 18) / 5.3))  # chars per line at font size 10
    for title, lines, accent in cards:
        col = heights.index(min(heights))
        cx = x + col * (col_w + col_gap)
        cy = heights[col]
        rows = sum(max(1, -(-len(ln) // cpl)) for ln in lines) if lines else 1
        h = 24 + rows * LINE_H + 10
        cv.box(title, cx, cy, col_w, 24, ST["card_h"])
        cv.box(bullets(lines), cx, cy + 24, col_w, h - 24,
               ST["body_accent"] if accent else ST["body"])
        heights[col] = cy + h + gap
    return max(heights)


def build_page(spec: dict, idx: int) -> tuple[str, int, int]:
    W = 1900
    cv = Canvas(spec["tab"])
    top = spec.get("subtitle", "")

    # ---- header band
    cv.box(f"TAKEOVER SCANNER  /  {spec['tab'].upper()}   —   {spec.get('tagline', '')}",
           0, 0, W, 42, ST["hdr"])
    cv.box(f"takeover-scanner v0.5.0   |   schema v32   |   page {idx + 1}/{len(TABS)}",
           W - 430, 0, 414, 42, ST["sub"])

    # ---- burp-style module tab strip (2 rows)
    per_row = 16
    for i, name in enumerate(TABS):
        row, col = divmod(i, per_row)
        cv.box(name, PAD + col * (TAB_W + 2), 50 + row * (TAB_H + 3),
               TAB_W, TAB_H, ST["tab_on"] if i == idx else ST["tab_off"])

    y_content = 50 + 2 * (TAB_H + 3) + 12

    # ---- left sidebar: sub-tabs of this module
    sx, sw = PAD, 236
    subs = spec.get("subtabs", [])
    sh = 26 + max(1, len(subs)) * 26 + 8
    cv.box(f"{spec['tab']} — panels", sx, y_content, sw, 26, ST["side_h"])
    for j, sub in enumerate(subs):
        cv.box(sub, sx, y_content + 26 + j * 26, sw, 26,
               ST["side_on"] if j == 0 else ST["side"])

    # sidebar footer: source files
    fy = y_content + 26 + max(1, len(subs)) * 26 + 10
    files = spec.get("files", [])
    if files:
        cv.box("Source of truth", sx, fy, sw, 24, ST["side_h"])
        cv.box(codeblock(files), sx, fy + 24, sw, 24 + len(files) * 13 + 8, ST["body"])

    # ---- card columns
    cx = sx + sw + PAD
    avail = W - cx - PAD
    n_cols = 3
    gap = 12
    col_w = (avail - (n_cols - 1) * gap) // n_cols
    cards = []
    if spec.get("cards"):
        cards = [(t, l, a) for (t, l, a) in spec["cards"]]
    else:
        cards = [
            ("Purpose", spec.get("purpose", []), True),
            ("Capabilities", spec.get("capabilities", []), False),
            ("Data written", spec.get("data", []), False),
            ("Configuration", spec.get("config", []), False),
            ("CLI surface", spec.get("cli", []), False),
            ("API surface", spec.get("api", []), False),
        ]
    cursor = card_cols(cv, cards, cx, y_content, col_w, gap, 12, n_cols)

    # ---- pipeline strip
    flow = spec.get("flow", [])
    fy2 = cursor + 18
    if flow:
        cv.box("PIPELINE  ·  " + spec.get("flow_title", "request flow"),
               cx, fy2, avail, 24, ST["card_h"])
        n = len(flow)
        fgap = 30
        fw = (avail - (n - 1) * fgap) // n
        ids = []
        for k, step in enumerate(flow):
            fx = cx + k * (fw + fgap)
            style = ST["flow_io"] if k in (0, n - 1) else ST["flow"]
            ids.append(cv.box(step, fx, fy2 + 34, fw, 56, style))
        for a, b in zip(ids, ids[1:]):
            cv.edge(a, b)
        fy2 += 34 + 56 + 16

    # ---- console + legend
    con_h = 92
    cv.box("CONSOLE  ·  task queue / audit stream", PAD, fy2, W - 2 * PAD, 24, ST["card_h"])
    con = spec.get("console") or [
        "$ python -m scanner.main ...",
        "queue: task claimed -> running -> done",
        "audit: JSONL event appended (timestamp, actor, action)",
        "telemetry: counters + span export when configured",
    ]
    cv.box(codeblock(con), PAD, fy2 + 24, W - 2 * PAD, con_h, ST["console"])

    ly = fy2 + 24 + con_h + 12
    legend = ("LEGEND   dark = entry/exit of the pipeline   orange = processing step   "
              "dashed = toggle/optional   grey panels = configuration   "
              "green console = queue + audit output")
    cv.box(legend, PAD, ly, W - 2 * PAD, 28, ST["legend"])

    height = ly + 28 + 24
    return cv.xml(W, height), W, height


# ---------------------------------------------------------------------------
# page data
# ---------------------------------------------------------------------------
PAGES: list[dict] = [
    {
        "tab": "Overview", "tagline": "whole platform on one surface",
        "subtabs": ["Layers", "Engines", "Interfaces", "Storage", "Safety model"],
        "purpose": [
            "Self-hosted subdomain-takeover detection and management platform for",
            "authorized bug-bounty and enterprise security programmes.",
            "Offline-capable: no external SaaS, no CDN, AI has a local fallback.",
            "Every action is scope-gated by a legal gate that hard-fails out-of-scope roots.",
        ],
        "capabilities": [
            "Scan pipeline: discovery -> resolve -> verify -> fingerprint -> risk -> report -> persist",
            "30+ scanner modules, 22 delivered specs, 60 CLI groups",
            "35 functional workspace modules over one database",
            "143 ORM entities, schema v32, Alembic migrations 0001-0015",
            "7 report formats: JSON, CSV, MD, HTML, XML, SARIF, PDF",
            "Durable queue + distributed workers + cron scheduler",
            "Security checks V2: auth, authz, misconfig, disclosure, headers, TLS, CSP, CORS",
        ],
        "data": ["Domain", "Subdomain", "Scan", "Finding", "Task", "Report", "Evidence", "AssetRelation"],
        "config": ["scope.allow  (legal gate — ships as [example.com])", "require_authorization: true",
                   "egress_guard: true", "allow_private: false"],
        "cli": ["scan full <root> --passive", "scan <recon|crawl|intelligence|takeover|security|report>",
                "assess <target> --authorize --modules ...", "workflow status <root>"],
        "api": ["GET /api/version", "GET /api/health", "GET /api/stats", "POST /api/scans (202)"],
        "flow": ["Operator", "Scope gate", "Discovery", "Verify", "Risk", "Report", "DB"],
        "flow_title": "end-to-end scan",
        "files": ["scanner/main.py", "scanner/core/", "scanner/platform/", "scanner/security/"],
    },
    {
        "tab": "Dashboard", "tagline": "live program posture",
        "subtabs": ["Overview", "Severity", "Providers", "Queue", "Recent findings", "Charts"],
        "purpose": ["Read-only projection of persisted state: posture, severity mix, provider mix,",
                    "queue depth and the newest findings. Charts are inline SVG (no CDN)."],
        "capabilities": ["Severity distribution (critical/high/medium/low/info)",
                         "Provider distribution across fingerprints",
                         "Scan stats: total/completed/failed/in_progress/progress_pct",
                         "Queue state and worker health",
                         "Dashboard pages selectable per role"],
        "data": ["Scan", "Finding", "Task", "TaskRun", "Report", "WorkerNode"],
        "config": ["retention_days", "refresh interval", "role -> visible pages"],
        "cli": ["dashboard pages --role admin", "dashboard show --program 1 --page findings --limit 25",
                "dashboard risk --program 1", "report dashboard --db scanner.db --out dashboard.html"],
        "api": ["GET /api/dashboard", "GET /api/stats", "GET /api/severity", "GET /api/providers",
                "GET /api/analytics"],
        "flow": ["DB read", "Aggregate", "Render SVG", "Serve"],
        "files": ["scanner/reporting/dashboard.py", "scanner/reporting/web.py", "scanner/platform/api.py"],
    },
    {
        "tab": "Programs", "tagline": "engagements, scope and membership",
        "subtabs": ["Programs", "Scope rules", "Notes", "Members", "History", "Export"],
        "purpose": ["Program-scoped engagement container: scope version, rules, encrypted notes,",
                    "membership and an immutable change history."],
        "capabilities": ["Create program; creator becomes lead",
                         "Set-status: open / paused / closed",
                         "Scope rules with deny-wins precedence and version bump",
                         "Research notes (encrypted when a key is set)",
                         "Lead-only membership invites with roles",
                         "Program export to JSON"],
        "data": ["Program", "ScopeRule", "ResearchNote", "ProgramHistory", "ProgramMember", "Organization"],
        "config": ["require_authorization", "program status gate on scan"],
        "cli": ["program init --name X --platform bugcrowd --user-id 1", "program list --user-id 1",
                "program show 1 --user-id 1", "program set-status 1 --status closed --user-id 1",
                "program scope add --program 1 --kind deny --value bad.example.com",
                "program note add --program 1 --body '...'", "program member add --program 1 --user 2 --role researcher",
                "program history 1", "program export 1 --out program.json"],
        "api": ["GET/POST /api/programs", "GET /api/programs/{id}", "GET/POST /api/programs/{id}/scope",
                "DELETE /api/programs/{id}/scope/{rule_id}", "GET/POST /api/programs/{id}/notes",
                "GET/POST /api/programs/{id}/members", "GET /api/programs/{id}/history"],
        "flow": ["Program", "Scope version", "Rules (allow/deny)", "Scan gate"],
        "files": ["scanner/core/orgs.py", "scanner/core/scope.py", "scanner/platform/api.py"],
    },
    {
        "tab": "Scope", "tagline": "the legal gate",
        "subtabs": ["Allow list", "Deny rules", "Authorization", "Engagement config", "Preflight"],
        "purpose": ["Hard fail-closed gate evaluated before any network action. Out-of-scope roots",
                    "are rejected, not warned. Deny rules always beat allow rules."],
        "capabilities": ["allow / exclude wildcard roots",
                         "Deny-wins precedence, per-program rules",
                         "require_authorization forces an explicit authorization block",
                         "Per-engagement config written by `engagement init`",
                         "config preflight fails fast before a scan"],
        "data": ["ScopeRule", "Target", "Meta"],
        "config": ["scope.allow: [example.com]", "scope.exclude: []", "require_authorization: true",
                   "egress_guard: true  (blocks private/loopback)"],
        "cli": ["engagement init --client X --roots a.com,b.com --program P",
                "program scope add --program 1 --kind deny --value bad.example.com",
                "program scope list --program 1", "program scope remove --program 1 --rule-id 2",
                "config validate --config scanner/config.yaml", "config preflight --config scanner/config.yaml"],
        "api": ["GET /api/programs/{id}/scope", "POST /api/programs/{id}/scope", "GET /api/targets"],
        "flow": ["Target", "Normalize", "Match allow", "Match deny", "Authorized?", "Proceed / Reject"],
        "flow_title": "scope enforcement",
        "files": ["scanner/core/scope.py", "scanner/platform/authorization.py", "scanner/platform/claim.py"],
    },
    {
        "tab": "Assets", "tagline": "inventory, relations and criticality",
        "subtabs": ["Inventory", "Tags", "Criticality", "Relations", "History", "Enrichment", "Evidence"],
        "purpose": ["Every target enriched with type, owner, tags, cloud/CDN, criticality and",
                    "explainable reasons; deduplicated relations and a queryable timeline."],
        "capabilities": ["Type / status / tag / min-criticality filters",
                         "CNAME, IP, certificate and technology relationships",
                         "Passive cloud inference from CNAME, cert issuer and IP metadata",
                         "Per-asset history and timeline",
                         "JSON/CSV graph export and asset evidence bundles (snapshot, cert PEM, DNS diff)"],
        "data": ["Target", "AssetTag", "AssetHistory", "AssetRelation", "AssetTimeline",
                 "IpAsset", "IntelligenceScore", "DnsRecord", "CertRecord"],
        "config": ["enable_assets", "risk rank = severity x criticality"],
        "cli": ["asset add --program 1 --value api.example.com --type api",
                "asset list --program 1 --tag admin --min-criticality 80",
                "asset show --program 1 --value api.example.com",
                "asset tag|criticality|relations|history --program 1 --value ...",
                "asset enrich --program 1 --root example.com",
                "asset evidence --program 1 --value api.example.com --out-dir ev",
                "asset export --program 1 --format csv --output assets.csv"],
        "api": ["GET /api/assets (type/status/tag/min_criticality)", "GET /api/assets/{id}",
                "GET /api/assets/{id}/relations", "GET /api/assets/{id}/history",
                "GET /api/assets/{id}/evidence", "GET /api/assets/export", "GET /api/assets/enrich"],
        "flow": ["Discovery", "Classify", "Tag + criticality", "Relations", "Timeline", "Export"],
        "files": ["scanner/risk/assets.py", "scanner/risk/assetext.py", "scanner/platform/asset_intel.py"],
    },
    {
        "tab": "Recon", "tagline": "multi-source enumeration with provenance",
        "subtabs": ["Runs", "Passive sources", "Active sources", "Results", "Diff", "Import/Export"],
        "purpose": ["Passive and active subdomain enumeration. Every result keeps its source,",
                    "timestamp and confidence; run-to-run diffs are reproducible."],
        "capabilities": ["Passive: crt.sh, Anubis, RapidDNS, BufferOver, Wayback CDX, URLScan, HackerTarget, mnemonic, local cache",
                         "Active: resolver wordlist, permutation expansion, vhost probing, ASN->IP, TLS SNI",
                         "Parallel sources with per-source enable/disable toggles",
                         "Top-20 TCP connect scans gated by recon_rate + egress guard",
                         "nmap XML/grepable import, confidence merge, diff manifests",
                         "Queue submission with --queue"],
        "data": ["ReconSource", "ReconResult", "IpAsset", "DnsRecord", "TechHit", "Target"],
        "config": ["recon_mode: passive", "recon_port_scan: false", "recon_rate: 10.0",
                   "recon_top_ports: 20", "recon_enrich: true",
                   "recon_enabled_sources / recon_disabled_sources"],
        "cli": ["recon run --program 1 --root example.com --mode passive",
                "recon sources --program 1", "recon import --program 1 --path assets.json",
                "recon import-nmap --program 1 --path scan.xml",
                "recon export --program 1 --root example.com --out-dir ev", "recon ports --program 1"],
        "api": ["GET /api/recon/jobs", "GET /api/recon/results", "POST /api/recon/run",
                "GET /api/recon/export", "POST /api/recon/import-nmap", "GET /api/recon/ports"],
        "flow": ["Seeds", "Passive sources", "Active sources", "Merge + confidence", "Diff", "Persist"],
        "files": ["scanner/discovery/discovery.py", "scanner/discovery/resolver.py", "scanner/platform/recon_intel.py"],
    },
    {
        "tab": "Crawler", "tagline": "job-backed asynchronous crawling",
        "subtabs": ["Jobs", "URLs", "Parameters", "Forms", "Graph", "Sessions", "Queue"],
        "purpose": ["Canonical-deduplicating crawler with priority queueing, depth/host caps,",
                    "robots respect, sitemap seeds and auth-aware encrypted sessions."],
        "capabilities": ["Concurrent fetching with per-host politeness",
                         "Depth, host and page caps; durable resume of pending rows",
                         "robots.txt respected; overrides are audit-logged",
                         "Extracts links, forms, query/body/hidden parameters, JS files, DOM snapshots",
                         "Optional Playwright rendering",
                         "Crawl graph export; retention purge by crawl_retention_days"],
        "data": ["CrawlJob", "CrawlUrl", "CrawlParam", "CrawlForm", "CrawlSession",
                 "WebUrl", "Endpoint", "Parameter"],
        "config": ["crawl_enabled", "crawl_max_pages: 100", "crawl_max_depth: 3", "crawl_max_hosts: 10",
                   "crawl_concurrency: 10", "crawl_timeout: 15.0", "crawl_respect_robots: true",
                   "crawl_render_js: false", "crawl_queue", "crawl_retention_days", "crawl_max_pending"],
        "cli": ["crawl run --program 1 --seed https://example.com/ [--auth-profile default]",
                "crawl resume --program 1 --job 1", "crawl jobs|urls|params|forms --program 1",
                "crawl graph --program 1 --job 1 --output graph.json",
                "crawl import sitemap --program 1 --path sitemap.xml",
                "crawl enqueue / crawl worker / crawl stats",
                "crawl endpoints|js|tech --program 1"],
        "api": ["POST /api/crawl/run", "GET /api/crawl/jobs|urls|params|forms|graph",
                "POST /api/crawler/run", "GET /api/crawler/stats", "POST /api/crawler/resume",
                "GET /api/crawler/jobs|urls|js|params|endpoints|technologies"],
        "flow": ["Seeds", "Canonicalize", "Priority queue", "Fetch", "Extract", "Store", "Graph"],
        "files": ["scanner/platform/crawler/", "scanner/platform/crawl/", "docs/CRAWLER.md"],
    },
    {
        "tab": "HTTP", "tagline": "response analysis, baselines and diffs",
        "subtabs": ["Observations", "Headers", "Cookies", "CORS", "Cache", "Errors", "Diffs"],
        "purpose": ["Evaluates crawl responses for header, cookie, CORS, cache, error and",
                    "redirect weaknesses; sensitive values are hashed, never stored raw."],
        "capabilities": ["Missing/weak CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy",
                         "CORS wildcard and credential reflection",
                         "Cookie Secure / HttpOnly / SameSite",
                         "Sensitive-path cache policy",
                         "Stack / framework / debug / version-banner leakage",
                         "External and auth redirect behaviour",
                         "Baseline capture and field-level diff"],
        "data": ["HttpObservation", "HttpBaseline", "HttpDiff"],
        "config": ["http_timeout", "http_max_body", "http_full_capture", "http_screenshots",
                   "egress_guard", "allow_private", "verify_ssl", "user_agent"],
        "cli": ["http analyze --program 1 --job 1", "http diff --program 1 --baseline 1"],
        "api": ["GET /api/http/observations", "POST /api/http/analyze"],
        "flow": ["Crawl responses", "Extract headers", "Rules", "Redact", "Baseline", "Diff"],
        "files": ["scanner/platform/http_intel.py", "scanner/platform/intel.py"],
    },
    {
        "tab": "JavaScript", "tagline": "endpoint, secret and library extraction",
        "subtabs": ["Files", "Endpoints", "Secret candidates", "Libraries", "Source maps"],
        "purpose": ["Downloads in-scope JavaScript, extracts endpoints, secrets and libraries,",
                    "follows source maps, and stores redacted evidence only."],
        "capabilities": ["Collect from crawl-supplied JS (in-scope hosts only)",
                         "Endpoint and route extraction",
                         "Secret candidates stored hashed and redacted",
                         "Client library and framework detection",
                         "Source-map discovery and optional blob encryption"],
        "data": ["JsFile", "JsEndpoint", "JsSecret", "JsLibrary"],
        "config": ["js_max_file_bytes: 2097152", "js_follow_source_maps: true", "js_encrypted_blob: false"],
        "cli": ["js collect --program 1 --job 1", "js analyze --program 1 --job 1",
                "js secrets --program 1 --kind aws_key"],
        "api": ["GET /api/js/files", "GET /api/js/endpoints", "GET /api/js/secrets",
                "POST /api/js/collect", "POST /api/js/analyze"],
        "flow": ["Crawl job", "Download JS", "Parse", "Source maps", "Extract", "Redact + hash", "Store"],
        "files": ["scanner/platform/js_intel.py", "scanner/platform/crawler/js_analyzer.py"],
    },
    {
        "tab": "APIs", "tagline": "spec import, discovery and API testing",
        "subtabs": ["Specs", "Endpoints", "GraphQL", "Tests", "Findings", "Destructive policy"],
        "purpose": ["Imports OpenAPI, Postman and GraphQL definitions, discovers endpoints from",
                    "evidence, and runs non-destructive API checks."],
        "capabilities": ["Spec import: OpenAPI, Postman collection, GraphQL SDL/introspection",
                         "Discovery from crawl and JS evidence",
                         "Checks: idor, bola, ratelimit, sensitive, massassign, graphql",
                         "Active testing requires --authorize",
                         "Destructive HTTP methods blocked unless api.allow_destructive"],
        "data": ["ApiSpec", "ApiEndpoint", "ApiGraphQL", "ApiTest"],
        "config": ["api.allow_destructive: false", "require_authorization"],
        "cli": ["api import --spec openapi.json --program 1", "api discover --program 1",
                "api test --kind idor --program 1 --authorize --identity session-a --identity session-b",
                "api test --kind ratelimit --program 1 --authorize --endpoint 7"],
        "api": ["GET/POST /api/api/specs", "GET /api/api/endpoints", "GET /api/api/tests",
                "POST /api/api/discover", "POST /api/api/test"],
        "flow": ["Spec / evidence", "Parse", "Normalize endpoints", "Select check", "Authorize", "Test", "Evidence"],
        "files": ["scanner/platform/api_testing.py", "scanner/platform/api.py"],
    },
    {
        "tab": "Access", "tagline": "authorization differential testing",
        "subtabs": ["Profiles", "Tests", "Permission matrix", "Evidence"],
        "purpose": ["Replays stored endpoints across encrypted session profiles, substitutes",
                    "object identifiers and records differential access evidence."],
        "capabilities": ["Profiles store encrypted cookies/storage state, never passwords",
                         "Horizontal and vertical privilege tests",
                         "Status / body / length comparison with differential evidence",
                         "Rebuilt role -> endpoint permission matrix"],
        "data": ["AuthProfile", "AccessTest", "PermissionMap", "ApiEndpoint"],
        "config": ["require_authorization (active tests)", "redaction of cookie values"],
        "cli": ["access profile add --program 1 --name alice --role user --cookies cookies.json",
                "access test --program 1 --kind horizontal --authorize --profile alice --profile bob",
                "access map --program 1"],
        "api": ["GET/POST /api/access/profiles", "GET/POST /api/access/tests", "POST /api/access/test",
                "GET/POST /api/access/map"],
        "flow": ["Profiles", "Endpoints", "Replay", "Compare", "Matrix", "Evidence"],
        "files": ["scanner/platform/access_control.py", "scanner/platform/authorization.py"],
    },
    {
        "tab": "Auth", "tagline": "authentication flow and token analysis",
        "subtabs": ["Flows", "Cookies", "Session", "OAuth", "MFA", "JWT"],
        "purpose": ["Captures sanitized login/registration/reset/session/OAuth/MFA flows and",
                    "records non-destructive observations."],
        "capabilities": ["Cookie flag and rotation/expiry checks",
                         "OAuth state, PKCE and scope observations",
                         "MFA bypass indicators",
                         "Account-enumeration response diffs",
                         "JWT metadata and claims parsed without storing the raw token;",
                         "signature verification is opt-in and never cracks secrets"],
        "data": ["AuthFlow", "AuthObservation", "JwtAnalysis"],
        "config": ["--secret for signature verification only", "raw token never persisted"],
        "cli": ["auth analyze --program 1 --flow flow.json", "auth jwt --program 1 --token-file token.txt",
                "auth flows --program 1"],
        "api": ["GET /api/auth/flows", "POST /api/auth/analyze", "POST /api/auth/jwt"],
        "flow": ["Flow capture", "Sanitize", "Rules", "Observations", "JWT metadata"],
        "files": ["scanner/platform/auth_security.py", "scanner/platform/sso.py"],
    },
    {
        "tab": "Vuln Research", "tagline": "evidence-driven, non-destructive checks",
        "subtabs": ["Candidates", "Payloads", "Scans", "Evidence", "Collaborator"],
        "purpose": ["Safe-marker scanning for common web classes. Every candidate needs a",
                    "differential response and a clean negative control."],
        "capabilities": ["Classes: xss, sqli, ssti, ssrf, redirect, upload, traversal (+ internal command/xxe)",
                         "Payload levels: safe (default) / balanced",
                         "Egress guarded to in-scope http(s); private/loopback blocked unless allowed",
                         "No external collaborator unless vuln.collaborator_domain is configured",
                         "Never promotes on a signature alone"],
        "data": ["VulnCandidate", "VulnPayload", "VulnEvidence"],
        "config": ["vuln.payload_level: safe", "vuln.allow_private: false", "vuln.collaborator_domain"],
        "cli": ["vuln scan --program 1 --class xss --location https://t/q --param q",
                "vuln scan --program 1 --class sqli --location ... --baseline baseline.json",
                "vuln show --program 1 --class xss"],
        "api": ["GET /api/vuln/candidates", "POST /api/vuln/scan"],
        "flow": ["Target + param", "Payload set", "Inject marker", "Baseline diff", "Negative control", "Candidate"],
        "files": ["scanner/platform/vuln_research.py", "scanner/platform/validation.py"],
    },
    {
        "tab": "Browser", "tagline": "recordable Playwright automation",
        "subtabs": ["Sessions", "Recordings", "Runs", "Events", "Screenshots"],
        "purpose": ["Encrypted browser sessions and reusable recorded workflows, replayable",
                    "headlessly with scope-guarded navigation."],
        "capabilities": ["Action list: navigate / click / type / type_secret / wait / screenshot",
                         "Secrets entered via type_secret handles, never stored",
                         "Every navigation guarded to in-scope http(s) hosts",
                         "Request/response interception with redaction",
                         "DOM snapshots and PNG screenshots as evidence"],
        "data": ["BrowserSession", "BrowserRun", "BrowserEvent"],
        "config": ["browser.headless: true"],
        "cli": ["browser session new --program 1 --storage-file state.json",
                "browser record --program 1 --name login --actions actions.json",
                "browser run --program 1 --workflow 1", "browser show --program 1"],
        "api": ["GET /api/browser/runs", "POST /api/browser/run"],
        "flow": ["Session", "Record", "Workflow", "Replay", "Intercept", "DOM + PNG", "Events"],
        "files": ["scanner/platform/browser_automation.py", "scanner/reporting/screenshots.py"],
    },
    {
        "tab": "Validation", "tagline": "reproduction and false-positive reduction",
        "subtabs": ["Candidates", "Replays", "Scores", "Promotions", "PoC bundles"],
        "purpose": ["Reproduces a candidate with the same safe markers, compares against a",
                    "baseline and negative control, scores confidence, then promotes."],
        "capabilities": ["Confidence = reproducibility + differential strength + context +",
                         "negative-control cleanliness + uniqueness",
                         "Promotion only above validation.threshold with a clean control",
                         "Confirmed findings linked via finding_links with paired evidence",
                         "Safe PoC bundles; replay is scope-guarded and rate-limited"],
        "data": ["Validation", "ValidationRun", "FindingLink", "VulnCandidate"],
        "config": ["enable_validation: true", "validation.threshold", "validation_repeats: 2"],
        "cli": ["validate candidate --program 1 --id 42", "validate run --program 1",
                "validate report --report scan.json"],
        "api": ["GET /api/validate", "POST /api/validate"],
        "flow": ["Candidate", "Replay", "Baseline", "Negative control", "Score", "Threshold", "Promote"],
        "files": ["scanner/verify/validate.py", "scanner/verify/verifier.py", "scanner/platform/validation.py"],
    },
    {
        "tab": "Findings", "tagline": "lifecycle, severity and dedupe",
        "subtabs": ["List", "Detail", "Board", "Transitions", "Comments", "CVSS/CWE", "Timeline"],
        "purpose": ["Persisted lifecycle state machine with immutable events, CVSS/CWE severity",
                    "and evidence links."],
        "capabilities": ["Transitions (new/reviewing/confirmed/resolved/...) append events",
                         "Assignment to user and team",
                         "Severity override with a reason",
                         "CVSS 3.1 and 4.0 vectors plus CWE mapping",
                         "Comments, dedupe into a parent finding, board view",
                         "Promotion from a validated candidate with evidence"],
        "data": ["Finding", "FindingComment", "FindingEvent", "FindingEvidence", "FindingLink"],
        "config": ["risk weights: 0.4 confidence + 0.35 impact + 0.25 exploitability"],
        "cli": ["findings list --db scanner.db --program 1", "findings show 42 --db scanner.db",
                "findings transition 42 reviewing", "findings assign 42 alice --team red",
                "findings severity 42 high --reason confirmed", "findings comment 42 triaged",
                "findings board", "findings timeline 42", "findings cvss 42 'CVSS:3.1/...'",
                "findings cwe 42 CWE-89", "findings dedupe 43 42", "findings promote --candidate 7"],
        "api": ["GET /api/findings", "GET /api/findings/{id}", "POST /api/findings/{id}",
                "POST /api/findings/{id}/transition", "POST /api/findings/{id}/evidence",
                "POST /api/findings/promote"],
        "flow": ["Candidate", "Confirm", "Triage", "Assign", "Remediate", "Verify", "Close"],
        "files": ["scanner/risk/findings.py", "scanner/platform/claim.py", "scanner/platform/register.py"],
    },
    {
        "tab": "Evidence", "tagline": "tamper-evident evidence store",
        "subtabs": ["Repository", "Attachments", "Hash chain", "Verification", "Export"],
        "purpose": ["Central, versioned evidence with SHA-256 digests and an append-only hash",
                    "chain; optional encryption at rest."],
        "capabilities": ["Kinds: request / response / screenshot / snapshot / note",
                         "SHA-256 digest per artefact, recomputed on verify",
                         "Hash-chain verification across a program",
                         "Versioned finding attachments",
                         "Redacted export bundles"],
        "data": ["Evidence", "EvidenceLink", "EvidenceChain", "EvidenceAttachment"],
        "config": ["encryption at rest (Fernet)", "redaction on export"],
        "cli": ["evidence attach --finding-id 42 --file proof.txt", "evidence list --finding-id 42",
                "evidence verify --finding-id 42", "evidence add --program 1 --kind request --file req.txt",
                "evidence show 7", "evidence verify-chain --program 1",
                "evidence export --program 1 --out reports/evidence_bundle"],
        "api": ["GET /api/evidence", "GET /api/findings/{id}/evidence"],
        "flow": ["Artefact", "Redact", "Hash", "Chain append", "Store", "Verify", "Export"],
        "files": ["scanner/platform/evidence.py", "scanner/core/crypto_store.py"],
    },
    {
        "tab": "Reports", "tagline": "seven formats, signed and comparable",
        "subtabs": ["Generate", "Formats", "Executive", "Compare", "Sign/Verify", "Templates", "Bugcrowd"],
        "purpose": ["Renders persisted findings into professional deliverables, signed with HMAC",
                    "metadata and comparable between runs."],
        "capabilities": ["Formats: JSON, CSV, Markdown, HTML, XML, SARIF 2.1.0, PDF",
                         "Executive summary for non-technical readers",
                         "Run-to-run compare: added / removed / changed / new-risk",
                         "Approve, sign and verify (report-platform HMAC)",
                         "Templates stored in DB and addable from a body file",
                         "Bugcrowd-style per-finding report: VRT category, CVSS reasoning, redacted evidence"],
        "data": ["Report", "ReportMeta", "ReportTemplate", "FindingReport"],
        "config": ["report_dir", "per_scan_dirs: true", "Jinja autoescape on"],
        "cli": ["reports generate --program 1 --out reports --format all",
                "reports executive --program 1 --out reports", "reports list",
                "reports compare --previous a.json --current b.json",
                "reports approve 1 --approver alice --dir reports",
                "reports sign 1 --dir reports", "reports verify 1 --dir reports",
                "report generate --finding 42 --format md",
                "report template list | report template add --name custom --body-file tpl.md"],
        "api": ["GET /api/reports"],
        "flow": ["Findings", "Template", "Render", "Sign", "Approve", "Export"],
        "files": ["scanner/reporting/report.py", "scanner/reporting/reporting.py",
                  "scanner/reporting/bugcrowd.py"],
    },
    {
        "tab": "Tech Intel", "tagline": "passive technology fingerprinting",
        "subtabs": ["Detected", "Signatures", "Versions", "Risk", "Recommendations"],
        "purpose": ["Passive signature detection across frameworks, CMS, servers, JS libraries,",
                    "cloud, CDN and databases, with version and risk reasoning."],
        "capabilities": ["65 fingerprint signatures, extensible by custom YAML",
                         "Version extraction where observable",
                         "Risk rating and remediation recommendations",
                         "Per-asset and per-program listing",
                         "Plugin entry points in the subdomain_takeover_plugins group"],
        "data": ["Technology", "TechAsset", "TechRule", "TechnologyStack", "TechSignature", "TechHit"],
        "config": ["--custom-fingerprints path.yaml", "plugins.merge(base, extra)"],
        "cli": ["tech detect --program 1", "tech detect --program 1 --asset-id 5 --file resp.txt",
                "tech list", "tech list --program 1", "fingerprints list",
                "web-intel technologies --program 1"],
        "api": ["GET /api/tech", "GET /api/web/technologies"],
        "flow": ["Response / headers", "Signatures", "Version match", "Risk", "Recommend"],
        "files": ["scanner/platform/tech_intel.py", "scanner/platform/tech_engine.py",
                  "scanner/platform/plugins.py"],
    },
    {
        "tab": "Knowledge", "tagline": "encrypted research library",
        "subtabs": ["Entries", "Payloads", "Methods", "Search", "Links", "Export"],
        "purpose": ["Encrypted notes, payloads and methods with tags, full-text search and links",
                    "into findings and assets."],
        "capabilities": ["Kinds: note / payload / method / reference",
                         "Tag filtering and full-text search",
                         "Link entries to findings and assets",
                         "Attachment support",
                         "Bundle export"],
        "data": ["KBEntry", "KBLink", "KBAttachment"],
        "config": ["encryption key from RUNBOOK_SECRETS"],
        "cli": ["kb add --kind payload --title 'SQLi' --tags sqli --body \"' OR 1=1 --\"",
                "kb list --tag sqli", "kb show 1", "kb search 169.254",
                "kb link 1 --finding-id 42", "kb export --out reports/kb_export"],
        "api": ["GET /api/kb"],
        "flow": ["Entry", "Encrypt", "Index", "Search", "Link", "Export"],
        "files": ["scanner/platform/kb.py", "docs/RUNBOOK_SECRETS.md"],
    },
    {
        "tab": "Automation", "tagline": "DAG pipelines, retries and schedules",
        "subtabs": ["Workflows", "Runs", "Steps", "Schedules", "Logs", "Presets"],
        "purpose": ["Persistent, resumable module pipelines over one database. Completed modules",
                    "are skipped unless forced."],
        "capabilities": ["Steps: recon, assets, crawl, http, js, api, access, vuln, validate, report",
                         "Retries and resume per step",
                         "Cron schedules (5-field) and due-run execution",
                         "Presets: api-app, full",
                         "Persistent skip/force behaviour keyed by program/root/module"],
        "data": ["AutoWorkflow", "AutoWorkflowRun", "AutoWorkflowStep", "AutoSchedule",
                 "Workflow", "Task", "TaskRun", "Schedule", "Meta"],
        "config": ["workflow state in Meta", "retry policy per step"],
        "cli": ["workflow create --program 1 --name pipeline --steps recon,assets,crawl,http,js,api,vuln,validate,report",
                "workflow run --workflow 1", "workflow list --program 1", "workflow logs 1",
                "workflow schedule add --workflow 1 --cron '0 * * * *'",
                "workflow recon|crawl|intelligence|takeover|report|full|status <target>"],
        "api": ["GET /api/workflows", "POST /api/workflows/run", "GET /api/automation"],
        "flow": ["Trigger", "DAG resolve", "Step run", "Retry/skip", "Persist", "Schedule"],
        "files": ["scanner/workflow/engine.py", "scanner/workflow/workflows.py",
                  "scanner/platform/automation.py"],
    },
    {
        "tab": "Analytics", "tagline": "trends and rollups",
        "subtabs": ["Summary", "Trends", "Severity", "Technologies", "Export"],
        "purpose": ["Daily rollups and trend series computed from persisted findings and scans."],
        "capabilities": ["Program summary and risk score trend",
                         "Severity rollups by day",
                         "Per-technology statistics",
                         "CSV/JSON export",
                         "False-positive statistics"],
        "data": ["AnalyticsDaily", "AnalyticsTech", "AnalyticsSeverity", "Finding"],
        "config": ["rollup window / retention_days"],
        "cli": ["analytics summary --program 1", "analytics trend --program 1 --metric risk_score",
                "analytics export --program 1 --format csv --out reports/analytics.csv"],
        "api": ["GET /api/analytics"],
        "flow": ["Findings + scans", "Aggregate", "Daily rollup", "Series", "Export"],
        "files": ["scanner/reporting/analytics.py", "scanner/reporting/trends.py",
                  "scanner/reporting/fpstats.py"],
    },
    {
        "tab": "Quality", "tagline": "security and quality controls",
        "subtabs": ["Audit", "Retention", "Legal hold", "SBOM", "Sanitization"],
        "purpose": ["Operational controls that keep the platform compliant and its output safe."],
        "capabilities": ["Data audit across program artefacts",
                         "Retention purge by age (scans, crawl rows, findings)",
                         "Legal hold that blocks deletion",
                         "SBOM generation for supply-chain review",
                         "Sanitization helpers: text, filename, HTML, secret redaction, safe_host",
                         "Security headers, rate limiting, CSP on served pages"],
        "data": ["LegalHold", "Meta", "AuditLog (JSONL)", "Report"],
        "config": ["retention_days", "settings.retention_days", "crawl_retention_days"],
        "cli": ["quality audit --program 1", "quality retention --days 365",
                "quality hold add --program 1 --reason litigation",
                "quality hold list --program 1", "quality hold remove --hold-id 1"],
        "api": ["GET /api/quality", "GET/POST /api/quality/hold", "GET /api/audit"],
        "flow": ["Policy", "Scan artefacts", "Hold check", "Purge / keep", "Audit"],
        "files": ["scanner/platform/quality.py", "scanner/platform/sanitize.py",
                  "scanner/platform/sbom.py"],
    },
    {
        "tab": "Attack Surface", "tagline": "correlation, scoring and graph",
        "subtabs": ["Targets", "DNS", "Certificates", "Applications", "APIs", "Graph", "Changes", "Scores"],
        "purpose": ["Program-scoped collection, normalization, explainable scoring, relations,",
                    "timeline, graph and change diff with source attribution."],
        "capabilities": ["Sources: DNS, crt.sh, TLS/HTTP, local tech signatures, crawl/JS/API collectors,",
                         "opt-in VirusTotal / Shodan / Censys / SecurityTrails via --external",
                         "Explainable per-asset risk score",
                         "Relationship graph and neighbours",
                         "Change timeline and run diff",
                         "Queue-backed collection by default (--no-queue falls back)",
                         "PDF/JSON/MD/HTML intelligence reports (binary-safe PDF)"],
        "data": ["IntelligenceRecord", "IntelligenceScore", "AssetRelation", "WhoisRecord",
                 "CertRecord", "DnsRecord", "Target", "TechHit"],
        "config": ["--external requires API keys", "queue: true", "recon_* settings"],
        "cli": ["intelligence run --program 1 --target example.com",
                "intelligence collect --program 1 --target api.example.com",
                "intelligence score --program 1 --asset api.example.com",
                "intelligence graph --program 1 --out graph.json",
                "intelligence changes --program 1 --since 2026-01-01",
                "intelligence report --program 1 --out r.pdf --format pdf",
                "intelligence picture|dns|whois|targets|applications|cert|infra|apis|neighbors|diff",
                "intelligence ingest --program 1 --results results.json"],
        "api": ["GET /api/intelligence/records|targets|applications|dns|whois|cert|infrastructure",
                "GET /api/intelligence/web|javascript|apis|neighbors|graph|changes|scores",
                "GET /api/intelligence/picture|report|diff"],
        "flow": ["Collect", "Normalize", "Correlate", "Score", "Graph", "Diff", "Report"],
        "files": ["scanner/platform/attack_surface.py", "scanner/platform/intelligence.py",
                  "scanner/platform/intel.py"],
    },
    {
        "tab": "Network", "tagline": "ports, services and exposure",
        "subtabs": ["Assets", "Ports", "Services", "Banners", "Versions", "Exposures"],
        "purpose": ["Enterprise TCP discovery with optional UDP, banner grabbing, protocol",
                    "detection, TLS and version extraction, and exposure scoring."],
        "capabilities": ["TCP connect scan with host/port caps and rate limiting",
                         "Optional UDP probes (53/123/161 by default)",
                         "Banner and protocol detection, TLS analysis",
                         "Service version extraction and fingerprinting",
                         "Explainable network exposure score",
                         "Relations feed the intelligence graph and risk scoring"],
        "data": ["NetworkAsset", "PortScan", "NetworkService", "BannerEvidence", "ServiceVersion",
                 "NetworkExposure", "PortObservation", "ServiceFingerprint", "NetworkTimeline"],
        "config": ["network_enabled", "network_timeout: 3.0", "network_max_hosts: 5",
                   "network_max_ports: 50", "network_ports", "udp_enabled: false",
                   "network_udp_ports"],
        "cli": ["network scan --program 1", "network services --program 1",
                "network exposures --program 1", "recon ports --program 1"],
        "api": ["POST /api/network/scan", "GET /api/network/services", "GET /api/network/scans",
                "GET /api/network/exposures", "GET /api/network/banners"],
        "flow": ["Hosts", "Port scan", "Banner", "Protocol", "Version", "Exposure score"],
        "files": ["scanner/platform/network/", "scanner/platform/network_intel.py"],
    },
    {
        "tab": "Email", "tagline": "mail routing and domain metadata",
        "subtabs": ["Infrastructure", "MX", "SPF/DKIM/DMARC", "BIMI", "WHOIS history", "Findings"],
        "purpose": ["Correlates RDAP registration facts with MX routing, SPF, DKIM selectors,",
                    "DMARC policy, BIMI, provider attribution and hosting metadata."],
        "capabilities": ["Mail provider attribution and hosting metadata",
                         "WHOIS history recorded only when registration facts change",
                         "Mail security findings feed risk scoring and reports",
                         "Configurable DKIM selector list"],
        "data": ["EmailInfrastructure", "DomainMetadata", "WhoisHistory", "MailSecurityFinding"],
        "config": ["email_enabled", "email_timeout: 5.0",
                   "email_dkim_selectors: [google, selector1, selector2, facebook, default]"],
        "cli": ["email scan --program 1", "email infrastructure --program 1",
                "email findings --program 1", "email metadata --program 1",
                "email history --program 1"],
        "api": ["POST /api/email/scan", "GET /api/email/infrastructure",
                "GET /api/email/findings", "GET /api/email/metadata",
                "GET /api/email/whois-history"],
        "flow": ["Domain", "RDAP", "DNS mail records", "Evaluate", "Findings", "History"],
        "files": ["scanner/platform/email_intel.py", "scanner/platform/domain_intel.py"],
    },
    {
        "tab": "Takeover", "tagline": "the core detection engine",
        "subtabs": ["Candidates", "Fingerprints", "Verification", "Risk", "Claims", "Monitor"],
        "purpose": ["Discovery -> resolution -> multi-signal verification -> fingerprint match ->",
                    "risk scoring, with false-positive reduction and optional claim registration."],
        "capabilities": ["65 fingerprint signatures (GitHub Pages, S3, Azure, GCP, Heroku, Netlify,",
                         "Vercel, Firebase, Fastly, Shopify, and more)",
                         "Multi-signal verification: body + status + hash + header + redirect",
                         "3 retries honouring Retry-After, redirect-chain capture",
                         "FP reduction: wildcard DNS, CDN hints, parking hints, default pages",
                         "TLS analysis and Playwright screenshots as evidence",
                         "Risk: 0.4 confidence + 0.35 impact + 0.25 exploitability",
                         "Credentialed claim registration (S3 / GitHub Pages) or manual report",
                         "Change monitoring, alerting and notification"],
        "data": ["Domain", "Subdomain", "Finding", "Scan", "Fingerprint", "FingerprintHistory",
                 "Alert", "EvidenceAttachment"],
        "config": ["enable_tls", "enable_risk", "enable_accuracy", "accuracy_second_pass",
                   "enable_screenshots", "enable_monitor", "enable_notify", "auto_claim",
                   "max_retries_per_host: 3", "verify_paths", "verify_http_fallback"],
        "cli": ["scan full example.com --passive", "scan takeover example.com --program 1",
                "claim init|verify|register|list", "fingerprints list",
                "validate report --report scan.json", "scan full ... --monitor --notify"],
        "api": ["POST /api/scans", "GET /api/scans", "GET /api/domains", "GET /api/providers",
                "GET /api/severity"],
        "flow": ["Root", "Discovery", "Resolver", "Verifier", "Fingerprint", "Risk", "Finding"],
        "files": ["scanner/discovery/", "scanner/verify/verifier.py", "scanner/verify/fingerprints.py",
                  "scanner/risk/risk.py"],
    },
    {
        "tab": "Platform", "tagline": "identity, data and job infrastructure",
        "subtabs": ["Database", "Auth/RBAC", "Queue", "Workers", "Secrets", "Observability", "Migrations"],
        "purpose": ["The shared substrate every module writes through: ORM, identity, durable",
                    "queue, workers, secrets, telemetry and schema migrations."],
        "capabilities": ["143 ORM entities, schema v32, SQLite default + PostgreSQL/MySQL",
                         "bcrypt passwords, JWT sessions, TOTP 2FA, lockout, reset, password policy",
                         "RBAC: admin / operator / viewer plus custom roles",
                         "Orgs, teams, projects and tenants",
                         "API keys sk_ prefixed, hashed, legacy upgrade path",
                         "Durable queue with DLQ, requeue, cancel; worker heartbeat + graceful shutdown",
                         "Audit JSONL with rotation, Prometheus metrics, OTLP tracing",
                         "SSO / WebAuthn when optional deps installed",
                         "Alembic migrations 0001-0015"],
        "data": ["User", "Role", "AuthSession", "ApiKeyMeta", "Job", "WorkerNode", "Task", "TaskRun",
                 "Schedule", "Meta", "Tenant", "Organization", "SsoConfig", "WebAuthnCredential"],
        "config": ["require_api_key: true", "shard_count / shard_index", "retention_days",
                   "enable_wal", "rate_limit_global / per_host", "circuit_threshold / cooldown"],
        "cli": ["db stats|health|backup|restore|encrypt|decrypt|purge",
                "apikey migrate | apikey reset", "queue dead|requeue|cancel",
                "tasks enqueue|worker|stats|schedule-add|schedule-list",
                "serve --port 8088", "worker --worker-id w1 --max-jobs 1000", "health",
                "platform --db scanner.db --backup scanner.backup.db"],
        "api": ["POST /api/login", "GET /api/sso/providers", "GET /api/audit",
                "POST /api/webhook", "WS /ws/live", "GET /metrics"],
        "flow": ["Request", "Auth/RBAC", "Rate limit", "Queue", "Worker", "DB", "Metrics"],
        "files": ["scanner/core/db.py", "scanner/platform/auth.py", "scanner/core/state.py",
                  "scanner/platform/queue.py", "scanner/platform/workers.py"],
    },
    {
        "tab": "Settings", "tagline": "every runtime knob",
        "subtabs": ["Scanning", "Network", "Crawler", "Recon", "Safety", "Profiles", "Validation"],
        "cards": [
            ("Scanning core", [
                "concurrency: 50 (1..10000)", "per_request_delay: 0.0",
                "http_timeout: 10.0  |  dns_timeout: 5.0", "dns_retries: 2",
                "retry_backoff_base: 0.5  |  max_retry_after: 120.0",
                "resume: true  |  checkpoint_every: 25",
                "passive_only: false  |  recursive: false",
                "speed: fast | normal | deep", "verify_ssl: true  |  proxy  |  proxies[]",
                "user_agent  |  wordlist_file  |  report_dir", "per_scan_dirs: true",
                "max_retries_per_host: 3  |  host_limit",
            ], True),
            ("Verification & risk", [
                "enable_tls / enable_risk / enable_assets",
                "enable_accuracy / accuracy_second_pass",
                "enable_screenshots (Playwright)",
                "verify_paths: ['/']  |  verify_http_fallback",
                "verify_max_body: 65536",
                "enable_dns_deep / enable_san_propagation",
                "enable_monitor / enable_notify", "auto_claim: false", "auto_register: false",
                "enable_bulk_persist / enable_wal",
            ], False),
            ("Rate limits & resilience", [
                "rate_limit_global: 20.0 (0 = unlimited)",
                "rate_limit_per_host: 5.0",
                "circuit_threshold: 5", "circuit_cooldown: 30.0",
                "shard_count: 1  |  shard_index: 0",
                "progress_step: 1.0", "retention_days", "validation_repeats: 2",
            ], False),
            ("Network discovery", [
                "network_enabled: true", "network_timeout: 3.0",
                "network_max_hosts: 5", "network_max_ports: 50",
                "network_ports: [...]", "udp_enabled: false",
                "network_udp_ports: [53, 123, 161]",
            ], False),
            ("Recon engine", [
                "recon_mode: passive | active | full", "recon_port_scan: false",
                "recon_rate: 10.0", "recon_top_ports: 20", "recon_enrich: true",
                "recon_enabled_sources: []", "recon_disabled_sources: []",
            ], False),
            ("Crawler", [
                "crawl_enabled: true", "crawl_max_pages: 100", "crawl_max_depth: 3",
                "crawl_max_hosts: 10", "crawl_concurrency: 10", "crawl_timeout: 15.0",
                "crawl_respect_robots: true", "crawl_render_js: false",
                "crawl_queue: crawler", "crawl_max_pending: 1000",
                "crawl_retention_days: null",
            ], False),
            ("Web & JS intel", [
                "web_intel_enabled / web_intel_timeout: 10.0",
                "web_intel_max_sitemap_urls: 500",
                "web_intel_fetch_favicon: true",
                "js_max_file_bytes: 2097152",
                "js_follow_source_maps: true", "js_encrypted_blob: false",
                "http_max_body  |  http_full_capture  |  http_screenshots",
            ], False),
            ("Email & domain", [
                "email_enabled: true", "email_timeout: 5.0",
                "email_dkim_selectors: [google, selector1, selector2, facebook, default]",
            ], False),
            ("Safety & authorisation", [
                "scope.allow  (legal gate — hard fail)",
                "scope.exclude", "require_authorization: true",
                "egress_guard: true  (blocks private/loopback)",
                "allow_private: false", "api.allow_destructive: false",
                "vuln.payload_level: safe", "vuln.allow_private: false",
                "vuln.collaborator_domain", "require_api_key: true",
            ], True),
            ("Platform & auth", [
                "PASSWORD_MAX_AGE_DAYS: 90", "lockout: 5 failures -> 15 min",
                "JWT HS256, 12h expiry, DB-backed sessions",
                "rate limit: 120 req / 60 s per key",
                "pbkdf/bcrypt storage; API keys sk_ + 32-byte token",
            ], False),
            ("Config commands", [
                "config show --config <path>",
                "config validate --config <path>",
                "config preflight --config <path>",
                "config export --config <path> --out file",
                "config profile --profile fast|normal|deep --kind scan|environment",
                "config backup --config <path>",
                "ConfigVersionStore save/list/restore",
            ], False),
        ],
        "purpose": ["pydantic Config with validation, profiles and a version store. Invalid",
                    "values fail fast; profiles rewrite a coherent subset."],
        "flow": ["YAML", "pydantic validate", "Profile apply", "Runtime Config", "Modules"],
        "flow_title": "configuration resolution",
        "files": ["scanner/core/config.py", "scanner/config.yaml", "deploy/config.prod.yaml"],
    },
    {
        "tab": "Deployment", "tagline": "single node to cluster",
        "subtabs": ["Docker", "Compose", "Kubernetes", "Helm", "Nginx/TLS", "Observability", "Backup"],
        "purpose": ["Containerised, non-root deployment with healthchecks, persistent report",
                    "storage and optional Postgres."],
        "capabilities": ["Dockerfile: Python 3.13, non-root, healthcheck, Playwright",
                         "Compose: scanner + worker services",
                         "Kubernetes manifests and a Helm chart (deployment, values)",
                         "Nginx with TLS termination",
                         "Observability: Prometheus alerts + Grafana dashboard",
                         "backup.sh / restore.sh for the database and reports volume",
                         "CI workflow with tests"],
        "data": ["PostgreSQL or SQLite", "reports PVC", "queue tables"],
        "config": ["OTEL_EXPORTER_OTLP_ENDPOINT", "--metrics-port", "Sites/nginx origin config"],
        "cli": ["serve --host 127.0.0.1 --port 8088", "worker --worker-id w1",
                "gui --db scanner.db --port 8090", "scripts/backup.sh", "scripts/restore.sh"],
        "api": ["GET /metrics", "GET /api/health", "WS /ws/live"],
        "flow": ["Ingress", "Scanner pod", "Worker", "Postgres", "Reports PVC"],
        "files": ["deploy/Dockerfile", "deploy/docker-compose.yml", "deploy/kubernetes.yaml",
                  "deploy/helm/", "deploy/observability/"],
    },
    {
        "tab": "CLI", "tagline": "the full command surface",
        "subtabs": ["Scan", "Collect", "Analyse", "Manage", "Operate", "Admin"],
        "purpose": ["60 command groups under one entry point. The table below is the complete",
                    "surface as registered in scanner/main.py plus docs/COMMANDS.md."],
        "cards": [
            ("scan  (9)", [
                "full <root> [--passive --config --speed --proxy --no-resume",
                "  --metrics-port --monitor --notify --custom-fingerprints --db",
                "  --dashboard --serve --output]",
                "recon | crawl | intelligence | takeover <root> --program N",
                "security <root> --check auth|authz|misconfig|disclosure|headers|tls|csp|cors|all",
                "report <root> --program N --output dir",
            ], True),
            ("workflow  (13)", [
                "create --program N --name X --steps a,b,c",
                "run --workflow N  |  list --program N  |  logs N",
                "schedule add --workflow N --cron '0 * * * *'",
                "recon | crawl | intelligence | takeover | report | full | status <target>",
            ], False),
            ("config  (6)", [
                "show | validate | preflight | export | backup --config <path>",
                "profile --profile fast|normal|deep --kind scan|environment",
            ], False),
            ("db  (7)", [
                "stats | health | backup --out | restore --src",
                "encrypt <file> | decrypt <file> | purge --retention-days N",
            ], False),
            ("program  (11)", [
                "init --name --platform --user-id | list | show ID",
                "set-status ID --status open|paused|closed | export ID --out",
                "history ID",
                "scope add|list|remove --program N",
                "note add|list --program N",
                "member add --program N --user ID --role",
            ], False),
            ("asset  (10)", [
                "add | list | show | tag | criticality",
                "relations | history | enrich | evidence | export",
                "all take --program N and --value <asset>",
            ], False),
            ("recon  (6)", [
                "run --root --mode passive|active|full [--queue]",
                "sources | import --path | import-nmap --path",
                "export --root --out-dir | ports",
            ], False),
            ("crawl  (14) / crawler", [
                "run --seed [--auth-profile] | resume --job N",
                "jobs | urls | params | forms | graph --output",
                "import sitemap --path | endpoints | js | tech",
                "enqueue | worker | stats",
            ], False),
            ("http  (2) / js  (3)", [
                "http analyze --program N --job N",
                "http diff --program N --baseline N",
                "js collect --program N --job N",
                "js analyze --program N --job N",
                "js secrets --program N --kind aws_key",
            ], False),
            ("api  (3) / access  (3)", [
                "api import --spec file --program N",
                "api discover --program N",
                "api test --kind idor|bola|ratelimit|sensitive|massassign|graphql",
                "access profile add | access test | access map",
            ], False),
            ("auth  (3) / vuln  (2)", [
                "auth analyze --flow file | auth jwt --token-file | auth flows",
                "vuln scan --class xss|sqli|ssti|ssrf|redirect|upload|traversal",
                "vuln show --class X",
            ], False),
            ("browser  (4)", [
                "session new --storage-file | record --name --actions",
                "run --workflow N | show",
            ], False),
            ("validate  (3)", [
                "candidate --id N | run | report --report scan.json",
            ], False),
            ("findings  (12)", [
                "list | show | transition | assign | severity | comment",
                "board | timeline | cvss | cwe | dedupe | promote",
            ], False),
            ("evidence  (7)", [
                "attach --finding-id | list --finding-id | verify --finding-id",
                "add --kind --file | show ID | verify-chain | export --out",
            ], False),
            ("reports  (7) / report  (4)", [
                "reports generate --format all | executive | list | compare",
                "reports approve | sign | verify",
                "report generate --finding N --format md|html|json",
                "report template list|add | report dashboard | report run-due",
            ], False),
            ("intelligence  (20)", [
                "run | collect | ingest | show | score | picture",
                "graph | changes | report --format pdf",
                "dns | whois | targets | applications | cert | infra",
                "crawl | apis | neighbors | diff",
            ], False),
            ("network  (3) / email  (5)", [
                "network scan | services | exposures",
                "email scan | infrastructure | findings | metadata | history",
            ], False),
            ("web-intel  (6)", [
                "web-intel scan | parameters | robots | sitemap | favicons | technologies",
            ], False),
            ("tech  (2) / kb  (6)", [
                "tech detect --program N [--asset-id --file] | tech list",
                "kb add | list | show | search | link | export",
            ], False),
            ("automation & analytics", [
                "automation runs via workflow create/run/schedule",
                "analytics summary | trend --metric | export --format csv",
                "dashboard pages --role | show --page | risk",
                "parameters collect | list | dangerous | stats | export",
            ], False),
            ("quality  (5)", [
                "quality audit | retention --days",
                "quality hold add | list | remove",
            ], False),
            ("timeline / paths", [
                "timeline list | network | export --out",
                "attack-paths list --max-depth | graph --out",
            ], False),
            ("query helpers", [
                "cloud list | storage list",
                "graphql endpoints | historical urls | historical changes --since",
            ], False),
            ("operations", [
                "serve [--host --port] | worker [--worker-id --max-jobs]",
                "gui [--db --config --port] | health",
                "tasks enqueue|worker|stats|schedule-add|schedule-list",
                "queue dead|requeue|cancel | apikey migrate|reset",
                "schedule add|list|enable|rm|run",
                "interactive | repl | shell | reference | assess [target]",
                "engagement init --client --roots | claim init|verify|register|list",
                "fingerprints list | intel --host --source [--refresh]",
                "platform --db --backup",
            ], True),
        ],
        "console": [
            "$ python -m scanner.main <group> <subcommand> [options]",
            "$ alias: python -m scanner.main scan full example.com --passive",
            "workflow state: Meta(program, root, module) -> skip unless --force",
        ],
        "flow": ["python -m scanner.main", "click group", "subcommand", "scope gate", "engine", "DB/report"],
        "flow_title": "command dispatch",
        "files": ["scanner/main.py (3332 lines)", "docs/COMMANDS.md", "scanner/cli/"],
    },
]

# ---------------------------------------------------------------------------
def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    written = []
    for i, spec in enumerate(PAGES):
        xml, w, h = build_page(spec, i)
        idx = TABS.index(spec["tab"])
        name = f"{idx:02d}_{spec['tab'].lower().replace(' ', '-')}.drawio"
        path = os.path.join(OUT, name)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(xml)
        written.append((name, w, h, len(xml)))
    print(f"wrote {len(written)} files to {OUT}")
    for n, w, h, sz in written:
        print(f"  {n:34s} {w}x{h:4d}  {sz:>7d} bytes")


if __name__ == "__main__":
    main()
