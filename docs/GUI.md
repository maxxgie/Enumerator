# Local GUI Operations Console

## Launch

```powershell
python -m scanner.main gui --db scanner.db --config scanner/config.yaml --port 8090
```

Open `http://127.0.0.1:8090/gui`. The console is served by the existing
FastAPI/uvicorn stack. All HTML, CSS, JavaScript, charts and themes are bundled
under `scanner/gui/`; the UI does not load CDN assets.

The first run creates an administrator account. Subsequent runs require the
stored credentials. Authentication uses a signed HttpOnly cookie and the
existing platform RBAC/audit layer.

## Guided assessment

```powershell
python -m scanner.main assess example.com --authorize --modules recon,takeover,report
python -m scanner.main assess
```

`assess` prompts for a target when omitted, enforces scope and authorization,
creates a domain target, and runs the selected workflow modules through the
existing engine.

## Workstation

The GUI is a Burp-style research workstation. The top tab bar exposes 35
modules; the left sidebar is limited to global shortcuts (target, scope, active
jobs, findings, reports, settings). A bottom console shows task and timeline
events.

1. Dashboard
2. Target
3. Recon
4. Attack Surface
5. Discovery
6. DNS
7. Network
8. Web Crawler
9. Technologies
10. APIs
11. JavaScript
12. Parameters
13. GraphQL
14. Cloud
15. Storage
16. Email Intelligence
17. Historical Data
18. Security Checks
19. Authentication
20. Authorization
21. Misconfiguration
22. Information Disclosure
23. Headers
24. TLS
25. CSP
26. CORS
27. Takeover
28. Attack Paths
29. Findings
30. Evidence
31. Reports
32. Timeline
33. Assets
34. Workers
35. Settings

Each module renders real controls, configuration, live status, sub-tabs,
results, details, evidence, history and empty states. Modules with a supported
workflow expose start/stop/pause/resume actions. The generic workspace API is:

- `GET /gui/api/workspace/{module}`
- `POST /gui/api/workspace/{module}/action`
- `GET /gui/api/module/{module}/status`
- `GET /gui/api/module/{module}/results`
- `GET /gui/api/module/{module}/evidence`

Every workspace is a read-only projection of existing database records,
workflow modules, queue tasks, crawler data, reports, metrics or configuration.
No module is a static placeholder.

## Security model

- Scope and authorization checks remain fail-closed.
- Admin-only pages and user/role APIs require the `admin` permission.
- Passwords are hashed by the existing auth module.
- Sessions use signed cookies; RBAC and audit logging are preserved.
- The UI sends no credentials to external services.

## Main files

- `scanner/gui/app.py` — FastAPI factory, auth/RBAC, API routes, background jobs.
- `scanner/gui/main_window.py` — top-tab SPA shell, global sidebar and console.
- `scanner/gui/workspace.py` — 35-module registry and real-data adapters.
- `scanner/gui/service.py` — read-only data adapters over `Database`.
- `scanner/gui/static/app.js` — generic workspace rendering, controls, filters,
  details, evidence, task actions, search and theme switching.
- `scanner/gui/static/login.js` — first-run setup and login client.
- `scanner/gui/static/styles.css`, `theme-dark.css`, `theme-light.css` — local CSS.
- `scanner/gui/page_*.py` — page data loaders.
- `scanner/gui/components/` — chart/table/card/dialog/widget helpers.
- `scanner/main.py` — `gui` and `assess` CLI commands.

## Verification

```powershell
python -m compileall -q scanner tests
python -m pytest -q
```

The full suite currently passes with `347 passed`. The Headers and CSP modules include read-only HTTP observation panels. The JavaScript module exposes files, endpoints, redacted secret candidates, libraries, and source-map metadata. The APIs module exposes imported API specifications, REST/GraphQL endpoints, API tests, encrypted access profiles, access tests, and the permission matrix. Authentication security flows and JWT metadata are available through the CLI/API. Vulnerability research candidates (XSS/injection/SSRF/upload/traversal/redirect) are available through the `vuln` CLI and `/api/vuln/*`. Vulnerability validation (reproduction, confidence scoring, finding promotion) is available through the `validate` CLI and `/api/validate`. Finding management (CVSS 3.1/4.0 + CWE severity, lifecycle transitions, dedupe, evidence links) is available through the `findings` CLI and `/api/findings`. The centralized tamper-evident evidence store (SHA-256 hashing, optional encryption at rest, hash-chain verification, redacted export bundles) is available through the `evidence` CLI (`add`/`show`/`verify-chain`/`export`) and `/api/evidence`. Bugcrowd-style per-finding report generation (VRT category, CVSS severity reasoning, redacted evidence, md/html/json) is available through the `report` CLI (`generate`, `template`) and `/api/reports`. Technology intelligence (passive signature detection with version, risk, and recommendations across frameworks/CMS/servers/JS libs/cloud/CDN/database) is available through the `tech` CLI (`detect`, `list`) and `/api/tech`. The research knowledge base (encrypted notes/payloads/methods, tagging, full-text search, finding/asset links, export) is available through the `kb` CLI (`add`/`list`/`show`/`search`/`link`/`export`) and `/api/kb`. The automation workflow engine (DAG pipelines of recon/assets/crawl/http/js/api/vuln/validate/report steps with retries, resume, and schedules) is available through the `workflow` CLI (`create`/`run`/`list`/`logs`/`schedule`) and `/api/automation`. The platform dashboard (twelve read-only pages over existing data with search/filter/pagination plus an explainable program risk score) is available through the `dashboard` CLI (`pages`/`show`/`risk`) and `/api/dashboard`. Reporting & analytics (reproducible daily aggregates, tech adoption, severity trends, mean-time-to-confirm, and CSV/JSON export) is available through the `analytics` CLI (`summary`/`trend`/`export`) and `/api/analytics`. Security & quality controls (controls-matrix self-audit, retention purge with legal-hold override) are available through the `quality` CLI (`audit`/`retention`/`hold`) and `/api/quality`. The Attack Surface Intelligence engine (complete source-attributed target picture: records, assets, DNS, certs, technologies, relations, timeline, scores, graph, changes) is available through the `intelligence` CLI (`picture`/`run`/`show`/`graph`/`changes`/`score`/`report`) and `/api/intelligence/*`. Browser automation sessions, runs, and workflows are available through the `browser` CLI and `/api/browser/*`.