# Takeover Scanner — Feature Reference

Self-hosted, offline-capable **attack-surface / subdomain-takeover detection and
management platform** for bug-bounty and enterprise security teams. Pure Python
(?3.11) backend + React/TypeScript desktop-style GUI served by the backend itself.
Database: SQLite or PostgreSQL at schema v41 (Alembic-managed migrations).
No external SaaS is required to run: external intel sources are opt-in, AI has a
local heuristic fallback, and notifications/integrations degrade to local files.

> **Legal gate:** `scope.py` hard-fails any active scan whose root is not in
> `scope.allow`. `scanner/config.yaml` ships with `scope.allow: [example.com]` —
> **edit it to a real in-scope root** and start with `--passive` before any live use.
> Most active scan commands additionally require `--authorize`.

> **Verification note:** every count in this document was extracted directly from
> the code on 2026-12-10 (CLI tree walk, SQLAlchemy entity scan, `pytest --collect-only`,
> route-decorator scan). Where a number could not be verified exactly it is stated
> as a floor ("400+").

---

## 1. At a Glance

| Area | Built |
|---|---|
| Package | `takeover-scanner` **0.5.0** (`pyproject.toml`, GUI `package.json` also 0.5.0) |
| Python files | **210** under `scanner/`, **82** test files under `tests/`, 437 `.py` repo-wide |
| Tests | **650 collected** (`pytest --collect-only`, 16.8s); CI runs the full suite |
| Database | SQLAlchemy 2.0, **167 entities**, **schema v40**, SQLite (WAL) or PostgreSQL |
| Fingerprint signatures | **65** takeover-service signatures in `scanner/config.yaml` |
| Report formats | **7** — JSON, CSV, Markdown, HTML, XML, SARIF, PDF |
| CLI | **68 top-level commands**, 64 groups with subcommands, **378 leaf commands** |
| Security checks | **57 modules** (24 core + 33 packs), each with rules, severity, CWE, CVSS, remediation |
| Workflow modules | **17** named pipelines (recon ? crawl ? api ? access ? http ? js ? network ? email ? web ? intelligence ? takeover ? security ? parameters ? auth ? validate ? active_confirm ? report) |
| GUI | React 18 + TypeScript + Vite, **8 main tabs**, 52 navigation modules, 62 backend workspace modules, 17 dedicated screens |
| REST API | **214** route registrations in `scanner/platform/api/api.py` (149 GET, 59 POST, 3 PATCH, 3 DELETE) + **64** GUI-server routes; API-key/JWT auth, RBAC, rate limiting |
| Config settings | **135** keys in the `settings` section of `scanner/config.yaml`; 16 top-level config sections |
| External services required | **none** (offline-capable; passive-DNS/cloud intel opt-in via API keys) |
| GUI build | `cd gui && npm ci && npm run build` ? `gui/dist`, served statically by `scanner gui` |

---

## 2. Quick Start

```powershell
# GUI (recommended) — run the venv python from the repo root, not from gui/
.\venv\Scripts\python.exe -m scanner.main gui --port 8090
# then open http://127.0.0.1:8090

# CLI scan (passive first)
python -m scanner.main scan recon example.com --passive --authorize

# Full pipeline
python -m scanner.main scan full example.com --config scanner/config.yaml --authorize

# Rebuild the GUI after frontend changes
cd gui; npm ci --no-audit --no-fund; npm run build
```

Notes:

- Backend changes require restarting the `gui` server process.
- Tests use the **system** `python` (the venv has no pytest):
  `python -m pytest tests -q` (full suite, ~28 min) or a fast subset such as
  `python -m pytest tests/test_gui_api.py tests/test_scope_enforcement.py -q` (~70s).
- `ruff check scanner tests` must stay clean (blocking in CI).

---

## 3. Module Map (`scanner/`)

| Path | Contents |
|---|---|
| `scanner/main.py` | CLI entrypoint — all 68 top-level commands, thin wrappers over services |
| `scanner/cli/` | CLI command groups (`activity`, `catalog`, `discovery`, `display`, `operations`, `platform`, …) |
| `scanner/core/` | `db.py` (167 entities + `Database` facade + migrations), `config.py` (`Settings` model), `scope.py` (legal scope gate), `authorization.py` |
| `scanner/discovery/` | Subdomain enumeration: passive sources, DNS brute-force, permutations, SAN promotion |
| `scanner/verify/` | Takeover verification (DNS + HTTP/S), claims (`init`/`verify`/`register` TXT records) |
| `scanner/platform/` | API, auth/RBAC/SSO, intel/recon engines, vuln research, browser, crawler, cloud, email, network, web-intel, API testing, attack paths, graph, reporting, infra (queue/perf/ops) |
| `scanner/security/` | Security engine + 24 core check modules (`modules.py`) + 33 pack modules (`packs.py`) |
| `scanner/reporting/` | Report builders (7 formats), executive reporting, templates |
| `scanner/workflow/` | Workflow engine (17 modules), automation workflows, schedules |
| `scanner/gui/` | GUI backend support: `workspace.py` (62 workspace modules), `module_runner.py` |
| `scanner/gui_server.py` | FastAPI GUI server: serves `gui/dist`, mounts platform `/api`, WebSocket `/ws`, 64 GUI routes |
| `scanner/config.yaml` | Main config: settings (135 keys), scope, authorization, fingerprints (65), per-domain sections |
| `scanner/config.crypto.yaml`, `scanner/config.vinted.yaml`, `scanner/configs/` | Alternate/example engagement configs (`app.web.com.yaml`, `bitso.yaml`, `test.yaml`) |
| `scanner/wordlist.txt`, `scanner/content_wordlist.txt` | Subdomain permutation and content-discovery wordlists |

---

## 4. Scanning Engine

### Discovery (`discovery.py` and friends)

- **Passive sources** (configurable enable/disable lists + per-source rate limits/timeouts):
  crt.sh / CT logs (SSL transparency), SecurityTrails, Censys, Farsight DNSDB,
  PassiveTotal, VirusTotal — all key-gated via `settings` (`*_key` entries).
- **DNS brute-force** with permutation wordlist, tech-aware permutations
  (`enable_permutations`, `permutation_max_perms`), custom wordlist support.
- **TLS SAN promotion:** certificate SANs harvested from live certs are promoted
  to candidate subdomains (`enable_san_promotion`).
- **Active enumeration modes:** `recon_mode`, `recon_rate`, `recon_top_ports`,
  `recon_enrich`, `recon_port_scan` toggles.
- **Accuracy second pass** (`enable_accuracy`, `accuracy_second_pass`): re-resolve
  and cross-check candidates to cut false positives.
- **Wildcard handling:** wildcard-scope detection and target expansion
  (`expand_wildcards` CLI, `expand_wildcard_targets` in DB).

### Verification (`verifier.py`)

- CNAME-chain following to provider endpoints matched against the **65 fingerprint
  signatures** (`config.yaml` ? `fingerprints`, manageable via `fingerprints list` CLI
  and the GUI Fingerprints screen).
- HTTP fallback verification (`verify_http_fallback`), path probing (`verify_paths`),
  response-body size cap (`verify_max_body`).
- **Claims workflow:** `claim init` (generates provider verification TXT),
  `claim verify`, `claim register`, `claim list`; `auto_claim` / `auto_register` settings.

### Risk scoring (`risk.py`)

- Per-asset risk scores persisted (`score_asset`, `list_scores`), enable/disable via
  `enable_risk`; dashboard weights configurable (`criticality_weight`,
  `exposure_weight`, `severity_weight`).

### Evidence capture

- **Screenshots** via Playwright (`enable_screenshots`, headless configurable),
  stored per-scan/per-host (`per_scan_dirs`).
- **Evidence store** with hash-chained records (`EvidenceChain`, `append_evidence_chain`,
  `verify-chain` CLI) and optional encryption (`evidence.encrypt`); attach/list/show/export.
- **OOB/collaborator** server: `oob server|generate|inject|check|doctor` — DNS/HTTP
  callback listeners used by active-confirm SSRF/XXE probes.

### Queue, state, resilience

- Resumable checkpointing (`resume`, `checkpoint_every`), scan **sharding**
  (`shard_count` / `shard_index`), per-host retry caps (`max_retries_per_host`),
  exponential retry/backoff (`retry_backoff_base`, `max_retry_after`).
- **Rate limiting:** global + per-host (`rate_limit_global`, `rate_limit_per_host`),
  circuit breaker (`circuit_threshold`, `circuit_cooldown`), concurrency and
  per-request delay controls, proxy support (`proxy`, `proxies`), egress guard
  (`egress_guard`, `allow_private`).
- **Scan queue:** DB-backed queue + optional Redis (`tasks` CLI: enqueue/worker/stats/
  schedule-add/schedule-list; `queue dead|requeue|cancel`; DLQ handling), worker nodes
  with heartbeats (`worker` CLI, `register_worker`/`heartbeat_worker`).
- Bulk persistence (`enable_bulk_persist`) and SQLite WAL (`enable_wal`).

### Monitoring & alerting

- Scheduled re-scans (`monitor schedule|list-schedules|run-schedule`), change
  **delta** and **regression** detection between scans, `notify` CLI for operator alerts.
- Alert rules (`AlertRule` entity, suppression), notifications table, webhook delivery.

### Plugins & metrics

- Plugin system (`plugins.py`) for custom discovery/verification sources.
- Prometheus-style metrics (`metrics.py`, `/metrics` endpoint), audit log file
  (`audit_log` setting), login history tracking.

---

## 5. Intelligence Engines

### Reconnaissance (`platform/recon/`)

- Port/service scanning (`recon ports`, `network scan`), Nmap import (`import-nmap`),
  recon source registry (`sources`), result import/export (`import`/`export`).
- **Passive DNS** collection (`intelligence passive-dns`), **SSL history**
  (`intelligence ssl-history`, Merkle verification option `ssl_verify_merkle`).
- **Cloud asset discovery** (`intelligence cloud-assets`): AWS/GCP/Azure bucket and
  asset enumeration with optional permission checks.

### Asset intelligence (`platform/intel/`)

- Asset inventory: add/list/show/tag/criticality/relations/history (`asset` CLI group),
  wildcard expansion, enrichment (`asset enrich`), evidence export, permutation generation.
- Whois/DNS recording with history (`record_whois[_history]`, `latest_whois`).
- **Graph:** asset relationships (`IntelRelationship`, `related_to` graph queries),
  applications inventory, neighbors, infra view.
- **Snapshots & diffs:** `IntelSnapshot`/`IntelChange` — point-in-time pictures with
  change detection (`intelligence diff`, `changes`, `picture`).
- **Correlation engine:** finding/asset correlation (`correlate`, `correlate-context`),
  entity resolution (`/intelligence/entities/resolve`), reasoning records, research notes,
  intel events, pipelines (create/start/advance stages).
- **Hypotheses & prioritization:** `hypotheses`, `prioritize`, `understand`, `ask`
  (natural-language query over stored intel), `summary`, `compare`, `report`.
- **Deep assessment:** offline trust-boundary and application-flow reasoning
  over stored endpoint profiles (`research deep-assessment`, workflow module
  `deep_assessment`): classifies parameters by source trust/sink/expected
  defence, persists boundary hypotheses + reasoning decisions, infers
  multi-step flows (explicitly inference-only, with verification
  requirements), annotates profiles, and enqueues classification-aware crawl
  re-queues. See `docs/deep_assessment.md`.
- **Source assessment:** offline static analysis of a local source tree
  (`research source-assessment`, workflow module `source_assessment`):
  Python AST taint tracking plus multi-language line analysis and an
  optional Semgrep pass find user-input flows to SQL/command/file/
  redirect/XSS/SSRF/deserialisation sinks and hard-coded credentials;
  code routes are correlated to observed endpoint profiles and sinks
  persist as planner hypotheses + `source_analysis` decisions.
  Validation stays with the executor engines. See
  `docs/source_assessment.md`.
- **Attack paths:** graph building from findings/assets (`attack_paths` platform package:
  list/graph/build, depth-limited traversal, exporters for graph/report formats).

### Network intelligence

- Port observations, service fingerprints/banners/versions, exposures, network
  timeline (DB entities + `network` CLI: scan/services/exposures).

### Email intelligence

- Mail infrastructure, SPF/DKIM/DMARC analysis with configurable DKIM selectors,
  domain metadata (MX/NS/TXT), whois history, mail-security findings
  (`email scan|infrastructure|findings|metadata|history` CLI; `email_*` settings).

### Web content intelligence

- Robots.txt parsing, sitemap URL harvesting, favicon fingerprinting (hash matching),
  technology stack detection (`web-intel` CLI: scan/parameters/robots/sitemap/favicons/technologies).
- **Technology engine** (`tech_engine`): signature-based detection with confidence
  thresholds (`tech.strict_version`, `tech.min_confidence`), per-asset tech stacks
  cross-linked to CVEs via the library-cve security module.

### Web crawler (`crawl` CLI + platform crawler)

- Resume-capable crawl jobs with depth/page/host caps, concurrency, timeouts,
  robots respect (`crawl_respect_robots`), optional JS rendering (`crawl_render_js`).
- URL/parameter/form graph extraction, endpoints inventory, import of external
  crawl data (Burp/Postman-style kinds), queued crawl workers (`crawl enqueue|worker`),
  stats and retention purge.
- **Historical URLs** (`historical urls|changes`): archived URL diffing.

### JavaScript analysis

- JS file collection + analysis per crawl job (`js collect|analyze`), **secret
  scanning** (`js secrets`, `JsSecret` entity with kind filtering), source-map
  following (`js_follow_source_maps`), encrypted-blob handling (`js_encrypted_blob`).
- Library inventory (`JsLibrary`) feeding the library-cve checks.

### HTTP analysis

- Header/CSP/cookie analysis (`http analyze`), observations/baselines/diffs
  (`record_http_baseline`, `record_http_diff`), baseline capture from crawl or live
  fetch (`baseline capture|diff|drift|regression` with timing-drift thresholds).

### API testing (`api-test`, `access`, `platform/vuln/api_testing.py`)

- **Spec ingestion:** OpenAPI/Swagger (`api import`, `openapi-ingest`), Postman
  collections, GraphQL schemas — parsed into normalized endpoint inventories.
- **Endpoint security testing** (`api-testing` security module, `api test` CLI):
  unauthenticated access, method tampering, BOLA/IDOR across identities,
  mass-assignment and property-level authorization (`api-bola` module).
- **Access matrix:** role/endpoint **permission map** (`access map|profile|test`) —
  profiles capture cookies/storage-state per role; two-profile comparison
  (`access.require_two_profiles`) surfaces authorization gaps.
- **Auth flows:** captured-flow analysis (`auth analyze|flows`), **JWT analysis**
  (`auth jwt`: signature verification, weak-secret and header attacks via `jwt-attacks` module).
- **Authentication profiles:** stored profiles (`auth-profile create|create-disposable|
  list|get|update|delete`) including disposable-account creation flows, refresh
  configuration, session-state persistence; identity pool distinguishes primary vs.
  secondary identities for cross-identity checks.

### Browser automation (`browser` CLI, Playwright)

- Named sessions with storage-state persistence (`browser session`), login flows,
  **workflow recording** (`browser record`) and replay (`browser run`), event capture
  (`BrowserEvent`), screenshots.
- Headless/slow-mo/timeout configurable (`browser` config section); secret/screenshot dirs.

### Parameters intelligence

- Parameter classification and risk ranking (`parameters collect|list|dangerous|stats|export`),
  per-parameter intel records (`record_parameter_intel`), dangerous-parameter shortlist
  for fuzzing prioritization.

---

## 6. Vulnerability Research & Active Confirmation

- **Candidate generation** (`vuln scan|audit|show`; `VulnCandidate`, `VulnPayload`,
  `VulnEvidence` entities): XSS (reflected/stored/DOM), injection classes
  (SQL/NoSQL/command/SSTI/LDAP/XXE), SSRF, upload, traversal, open redirect —
  evidence-driven with negative controls and payload-aware detection.
- **Active confirmation** (`vuln active-confirm`, `active_confirm` workflow module):
  sends confirmation payloads with differential analysis and OOB markers; results
  written back as evidence; reduces false positives before promotion to findings.
- **Payload evasion** (`evasion` CLI): profile-based payload mutation, WAF detection,
  iterative deepening (`mutate|detect|test`, `EvasionProfile` entity).
- **Validation runs** (`validate` CLI + workflow): repeat verification
  (`validation_repeats`, `max_attempts`, negative-control requirement,
  confidence threshold), candidate status updates, finding linkage/promotion.
- **Vulnerability chains** (`vuln-chain` CLI): multi-finding chains with pre/post
  conditions, aggregate CVSS and blast-radius scoring (`VulnChain`/`VulnChainStep`).

---

## 7. Security Checks (57 modules)

Registered in the DB on engine start (`register_security_check`, rules with
severity/CWE/CVSS/remediation). Run via `scan security <module|all>`,
`assess --modules`, workflow `security` module, API, or GUI. Modules marked
**(opt-in)** send active probes and therefore require authorization; the rest are
analysis of already-collected data.

### Core modules (`scanner/security/modules.py`, 24)

| Module | Purpose |
|---|---|
| `auth` | Authentication checks |
| `authz` | Authorization checks |
| `misconfig` | Misconfiguration checks |
| `misconfig-lifecycle` | Misconfiguration lifecycle (Spec 40): expiry/recheck of misconfig findings |
| `disclosure` | Information disclosure |
| `headers` | Security headers |
| `tls` | TLS configuration |
| `csp` | Content-Security-Policy analysis |
| `cors` | CORS policy analysis |
| `library-cve` | Known-vulnerable JS libraries |
| `hostheader` | Host-header injection |
| `crlf` | CRLF / header injection |
| `cache-deception` | Web cache deception |
| `graphql-depth` | GraphQL introspection & suggestions |
| `idor-scale` | IDOR/BOLA readiness using two identities |
| `csrf-deep` | CSRF token / SameSite analysis |
| `saml-oauth-deep` | OAuth discovery + flow probes (opt-in) |
| `race` | Race-condition probe (opt-in) |
| `smuggling` | Request-smuggling probe (opt-in) |
| `websocket` | WebSocket CSWSH probe (opt-in) |
| `upload-xss` | Upload stored-XSS probe (opt-in) |
| `reflected-xss` | Reflected-XSS probe over discovered GET parameters |
| `stored-xss` | Authenticated stored-XSS probe (opt-in) |
| `ns-takeover` | NS-delegation takeover detection |

### Pack modules (`scanner/security/packs.py`, 33)

`openapi-ingest` (OpenAPI/Swagger ingestion), `content-discovery` (backup/source
files), `cms-pack` (CMS/framework exposure), `pii-sweep` (offline PII/secret sweep),
`takeover-enrich` (dangling-CNAME enrichment), `takeover-verify` (opt-in takeover
verification), `jwt-attacks`, `ssrf-depth` (opt-in), `dns-deep` (opt-in AXFR),
`dns-email` (SPF/DMARC/DKIM depth), `storage-probe` (opt-in), `storage-takeover`
(opt-in), `deserialization` (opt-in gadget chains), `oauth-attacks` (opt-in),
`graphql-schema` (opt-in introspection), `api-testing` (opt-in), `api-bola`
(opt-in BOLA/property-level auth), `cloud-native` (opt-in K8s/Docker/registry
exposure), `crown-jewel` (opt-in high-value assets), `asset-graph` (opt-in
relationship graph), `email-takeover`, `dnssec` (opt-in), `fastflux-dga` (opt-in
fast-flux/DGA detection), `cname-chain` (opt-in chain-loop/hijack risk), `ssti`
(opt-in advanced payloads), `prototype-pollution` (opt-in), `mass-assignment`
(opt-in), `saml-sso` (opt-in SAML/SSO testing), `websocket-security` (opt-in
enhanced), `dom-xss` (opt-in DOM/postMessage), `reflected-xss`, `stored-xss`,
`executive-reporting` (risk-posture reporting), `biz-logic` (opt-in business-logic
tampering), `ssrf-metadata` (opt-in cloud-metadata SSRF).

> `scan security` exposes 32 named modules + `all` as CLI subcommands; the
> remaining engine modules are reachable via `assess --modules`, the workflow
> engine, the API, and the GUI.

Each run records a `SecurityCheckRun` with per-check results, evidence attachments,
findings and recommendations (`add_security_evidence|finding|recommendation`).

---

## 8. Findings, Evidence, Reports

### Finding lifecycle

- States with guarded transitions (`findings transition`), assignment
  (`assign`, team-aware), severity override with reason, CVSS 3.1/4.0 vector
  scoring (`findings cvss`), CWE mapping (`findings cwe`), remediation text,
  due-date tracking (`due`), escalation, false-positive marking, risk acceptance,
  approval and verification gates (`approve`, `verify`).
- **Comments** (internal/external visibility), **timeline/audit trail**
  (`FindingEvent`, `timeline` CLI + GUI), **board view** by status, duplicate
  detection and dedupe (`duplicates`, `dedupe`), finding comparison (`compare`).
- **Promotion:** validated candidates become findings linked to their evidence
  (`promote`, `create_finding_from_candidate`).

### Evidence

- Attach files/observations to findings (`evidence attach|add|show|list`),
  hash-chained integrity (`verify-chain`, chain head tracking), export bundles
  (`evidence export`), per-finding evidence links.
- Screenshot and browser evidence stored under per-scan directories.

### Reports — 7 formats

JSON, CSV, Markdown, HTML, XML, SARIF, and binary-safe PDF (ReportLab), generated by
`scanner/reporting/report.py` (+ `reporting.py` executive layer). Features:

- Per-finding reports with templates (`report generate --template`, `report template
  list|add`), executive reports (`reports executive`), scheduled generation
  (`report run-due`), bundle comparison (`reports compare`), approval/signing/
  verification chain (`reports approve|sign|verify` with signing directory).
- Report templates are DB-stored (`ReportTemplate`, `FindingReport`) with versioning.
- Bugcrowd/VRT-style fields supported (`report.include_vrt` config knob).

---

## 9. Workflow & Automation

### Workflow engine (17 modules)

`recon ? crawl ? api ? access ? http ? js ? network ? email ? web ? intelligence ?
takeover ? security ? parameters ? auth ? validate ? active_confirm ? report`,
each runnable standalone against stored data or chained. Entry points:
`scan full` (whole pipeline with `--passive/--dns-deep/--speed/--proxy/--no-resume`),
`workflow full|status|create|run|list|logs|schedule`, `assess` (ad-hoc module set).

### Automation workflows & tasks

- Defined automation workflows with steps/runs/schedules DB entities
  (`AutoWorkflow`, `AutoWorkflowRun`, `AutoWorkflowStep`, `AutoSchedule`).
- **Task queue** (`tasks enqueue|worker|stats|schedule-add|schedule-list`) with
  priorities, heartbeats, timeouts, cancellation, dead-letter handling
  (`list_dead_tasks`, `requeue_task`), optional Redis backend.
- **Cron schedules** (`schedule add|list|enable|rm|run`, `due_schedules`) for scans,
  reports, and monitor runs.

### Blind hunt (`hunt` CLI)

Guided manual-hunting sessions: `init|list|show|next|explain|recon|map|intel|test|
validate|report|resume|pause|complete|notes|export|graph|tui` — phase-tracked
sessions (`HuntSession`/`HuntPhase`) that walk an operator through recon ? mapping ?
intel ? testing ? validation ? report, with a terminal UI.

### Engagement scaffolding

`engagement init` creates a per-engagement directory layout; `interactive`, `repl`,
and `shell` CLIs provide guided/REPL shells; `reference [section]` prints built-in
command documentation; animated terminal activity display during runs.

---

## 10. Programs, Teams, Tenancy, Users

- **Programs** (`program` CLI): create/list/show/set-status/export (JSON bundle),
  **scope rules** (`program scope add|list|remove` — allow/exclude kinds),
  notes, history, members with roles (`program member add`, `ensure_program_access`).
- **Teams & organizations** (`team create|list|show|add-member|remove-member`,
  `Organization`, `Team`, `Membership` entities).
- **Tenancy** (`tenant create|list|show|usage|set-quota|record-usage`): per-tenant
  settings/policy/quotas and usage metering (`TenantUsage`).
- **Users & auth:** password auth (passlib/bcrypt), **API keys** (hashed at rest,
  `apikey migrate|reset`, revoke/list, plaintext-key migration on upgrade),
  JWT sessions (`AuthSession`, refresh/verify), password reset flow, login history.
- **SSO/WebAuthn (optional extras):** SAML/OIDC provider config (`SsoConfig`),
  WebAuthn credential registration (fido2/signxml extras; degrade gracefully when absent).
- **RBAC roles:** admin (`*`), operator (`scan:run`, `scan:read`, `report:read`),
  viewer (`scan:read`, `report:read`) — enforced server-side and mirrored in the GUI
  (`gui/src/auth/permissions.ts`) to gate tabs/modules/subtabs.

---

## 11. REST API

### Platform API — `scanner/platform/api/api.py` (214 registrations)

149 GET / 59 POST / 3 PATCH / 3 DELETE, grouped by prefix (many routes are
registered both bare and under `/api/`):

| Prefix | Count | Contents |
|---|---|---|
| `/intelligence/*` | 54 | records, assets, graph (+detailed), changes, scores, snapshots+diff, correlations (+contextual), evidence, reasoning, notes, events, pipelines, summary, export, hypotheses, priorities, understand, ask, entities+resolve, memory compare |
| `/programs/*` (+`/api/…`) | 13 | program CRUD, export, scope, notes, history, members |
| `/auth/*`, `/login`, `/sso/*` | 14 | auth profiles CRUD, test-login, sessions refresh/verify, SSO providers |
| `/crawl/*`, `/crawler/*` | 18 | jobs, urls, graph, params, forms, run |
| `/assets/*` | 9 | asset CRUD, relations, enrich |
| `/recon/*` | 8 | sources/results, imports |
| `/web/*` | 7 | parameters, robots, sitemap, favicons, technologies, scan |
| `/access/*` | 6 | permission map, profiles, tests |
| `/findings/*` | 6 | list/show/transition etc. |
| `/email/*` | 5 | infrastructure, findings, metadata, whois-history, scan |
| `/js/*` | 5 | files/reanalyze, endpoints, secrets, libraries |
| `/network/*` | 4 | services, scans, exposures, banners |
| `/security/*` | 5 | checks registry, runs, results |
| `/reports/*` | 4 | list/generate formats |
| `/parameters`, `/queue`, `/http`, `/vuln`, `/browser`, `/validate`, `/evidence`, `/schedule`, `/audit`, `/integrations`, `/targets`, `/kb`, `/automation`, `/analytics`, `/quality`, `/scans`, `/workflows` | 2–3 each | module data + triggers |
| `/version`, `/health`, `/metrics`, `/stats`, `/severity`, `/providers`, `/domains`, `/tech`, `/dashboard`, `/webhook` | 1 each | meta/ops |

Auth: API-key or JWT bearer; per-route RBAC; rate limiting; OpenAPI docs via FastAPI.

### GUI server API — `scanner/gui_server.py` (64 `@api_app` routes + WS)

Mounted under `/api` alongside the platform API; the outer app adds WebSocket
`/ws`, `/health`, and an SPA fallback serving `gui/dist` (`/{full_path:path}`):

- `/gui/setup` (first-run wizard backend), `/gui/login|logout|me`, `/gui/users` CRUD
- `/gui/programs` CRUD + `/scope`, `/export`, `/history`
- `/gui/config` GET/POST, `/settings` GET/PUT/export-YAML
- `/gui/activity` (live log tail), `/ws/info`, `/ws/broadcast`
- `/modules` (+`/modules/settings/config` — registered **before**
  `/modules/{module_id}/config` so `settings` is not captured as an id),
  `/modules/{id}/config`, `/modules/{id}/run`, `/modules/{id}/subtabs/{subtab}`
- `/gui/queue` (+pause/resume/cancel), `/gui/jobs/{job_id}` polling
- `/gui/detect/findings|candidates`, `/gui/detect/run`
- `/gui/evidence` (+`{id}`), `/gui/attackpath`, `/gui/accuracy`, `/gui/workflow/run`
- `/gui/claims` (+init/verify), `/gui/validate` (+run), `/gui/kb` GET/POST
- `/gui/analytics`, `/gui/quality`, `/gui/apikeys` (+generate/revoke)
- `/gui/reports` (+generate), `/gui/fingerprints`, `/gui/integrations` GET/POST
- `/gui/schedule` (+run)

The GUI never re-implements backend logic: screens call these endpoints, which
invoke the same services as the CLI.

---

## 12. Desktop GUI (`gui/`)

React 18 + TypeScript + Vite + React Router 6 + Zustand + Axios
(`npm run build` = `tsc && vite build`; ESLint configured). Dev server via
`npm run dev`; production build is served by `python -m scanner.main gui`.

### Shell (dark/light themeable, persisted)

Title bar, menu bar, toolbar, main-tab bar, module-tab bar, collapsible
**238px rail**, **158px log dock** with live WebSocket log streaming, status bar.
Window-chrome metrics follow the design spec (32px titlebar, 27px menubar, ~30px
main tabs, ~26px module tabs, 23px statusbar). URL routing:
`/:mainTab?/:module?/:subtab?` — every level is bookmarkable.

### Navigation — 8 main tabs, 52 modules

| Main tab | Modules |
|---|---|
| Dashboard | dashboard, pipeline, analytics |
| Target | target, assets |
| Recon | recon, discovery, dns, technologies, fingerprints, email, historical |
| Attack Surface | attack-surface, attack-paths, crawler, api, graphql, parameters, javascript, network, cloud, storage |
| Security | security, active-confirm, detection, attackpath, validate, quality, claims, auth, authz, misconfig, disclosure, headers, tls, csp, cors, takeover |
| Findings | findings, evidence, timeline, reports, kb |
| Automation | workflows, tasks, schedule, workers |
| System | integrations, apikeys, users, evidence, settings |

The backend workspace registry (`scanner/gui/workspace.py`) serves **62** modules
(including granular security modules such as `library-cve`, `hostheader`, `crlf`,
`cache-deception`, `graphql-depth`, `idor-scale`, `race`, `smuggling`, `websocket`,
`upload-xss`, `openapi-ingest`, `content-discovery`, `cms-pack`, `pii-sweep`,
`takeover-enrich`, `takeover-verify`, `jwt-attacks`, `ssrf-depth`, `dns-deep`,
`storage-probe`, `biz-logic`, `dns-email`) with per-subtab columns and run actions.

### Dedicated screens (17, routed in `App.tsx`)

`SettingsScreen` (10 sections: General, Scanning, Network, Recon/Discovery,
Crawler, JavaScript, Email, Web Intelligence, Reporting, Advanced — Save/Revert/
Export-YAML against the 135 settings keys), `PipelineScreen`, `ReportsScreen`,
`TasksScreen`, `ScheduleScreen`, `IntegrationsScreen`, `ApiKeysScreen`,
`AnalyticsScreen`, `FingerprintsScreen`, `ValidateScreen`, `QualityScreen`,
`ClaimsScreen`, `KbScreen`, `DetectionScreen`, `WorkersScreen`, `AttackPathScreen`,
`EvidenceScreen`. All other modules render through the generic data-driven
`ModuleScreen` (metrics, sub-tabs, dense tables, run actions).

### Overlays & UX

- `LoginDialog`, 4-step `SetupDialog` first-run wizard (backend `/gui/setup`),
  `ProjectSelect` program picker, `GlobalSearch` (?K, 80+ destinations),
  `Notifications` panel, `HistoryDialog`, `AccessDenied` view for RBAC blocks.
- Store: persisted app state (user, theme, active program) in `appStore`;
  notification/toast store (`notifyStore`: last 100 notices, last 4 toasts).
- Live updates: `useWebSocket` hook (auto-reconnect, 3s backoff) feeds the log
  dock and activity views; mock-data fallback keeps screens usable when the API
  is unreachable.

---

## 13. Database (`scanner/core/db.py`)

- **167 SQLAlchemy entities**, **schema v40** with Alembic migrations in
  `migrations/`; SQLite primary (WAL pragmas), PostgreSQL via `psycopg` when configured.
- Entity families: programs/scope/members/notes/history; users/roles/sessions/
  password-resets/API-key metadata; teams/organizations/tenants/usage; targets/
  assets/tags/history/DNS cache/IP info; scans/findings/comments/events/evidence
  links/chains; reports/templates/report-meta; technologies/tech-assets/tech-rules/
  tech-signatures; KB entries/links/attachments; automation workflows/runs/steps/
  schedules; analytics daily/tech/severity rollups; legal holds;
  fingerprints/fingerprint-history; notifications/alerts/alert-rules; jobs/tasks/
  task-runs/schedules/workers; SSO configs/WebAuthn credentials; login history;
  security checks/runs/evidence/findings/recommendations/rules/check-results/
  evidence-attachments; intelligence records/whois/network assets/port observations/
  service fingerprints/timeline/port scans/banners/service versions/exposures;
  email infrastructure/domain metadata/whois history/mail findings; web parameters/
  robots/sitemap/favicon/tech-stacks; DNS records/cert records/tech hits/relations/
  asset timeline/scores; crawl jobs/urls/params/forms; HTTP observations/baselines/
  diffs; endpoints/parameters/parameter-intel; recon sources/results; IP assets;
  JS files/endpoints/secrets/libraries; API specs/endpoints/graphql/tests;
  auth profiles/access tests/permission maps/auth flows/observations/JWT analyses;
  vuln candidates/payloads/evidence; browser sessions/runs/events; workflows;
  hunt sessions/phases; validations/validation-runs/finding-links;
  attack paths/nodes/edges; applications/intel assets/relationships/snapshots/
  changes/correlations/evidence records/reasoning/entity resolutions/research
  notes/intel events/pipelines; scan auth profiles/session states; baseline
  captures; OOB servers/callbacks; evasion profiles; vuln chains/steps;
  scan schedules; notification records.
- `Database` facade: **400+ public methods** covering every entity family, plus
  pagination (`offset`/`limit`) on list endpoints, `stats`/`severity_distribution`/
  `provider_distribution` aggregates, `health_check`, `integrity_check`, `vacuum`,
  `backup`/`restore`, `purge_old_scans`, retention purge respecting legal holds.

---

## 14. Configuration

`scanner/config.yaml` — 16 top-level sections:

| Section | Contents |
|---|---|
| `settings` | **135 keys**: concurrency/delay/timeouts, retry + circuit breaker, resume/passive/verify flags, proxy + egress guard, rate limits, DNS/passive-DNS sources + keys (SecurityTrails, Censys, Farsight, DNSDB, VirusTotal, PassiveTotal), SSL/CT-log sources, AWS/GCP/Azure cloud keys + provider toggles, network port lists + UDP, email/DKIM selectors, web-intel, crawl limits, JS limits, recon toggles, authorization/validation gates, sharding, API-key requirement, per-scan dirs, claim automation, retention, notifications |
| `scope` | `allow` / `exclude` root rules (legal gate) |
| `authorization` | program, roots, permitted actions, expiry, max depth |
| `api` | max requests, destructive-action toggle, delay, GraphQL introspection, body cap |
| `access` | two-profile requirement, delay, request/body caps |
| `auth_security` | flow cap, JWT signature verification, delay/body caps |
| `vuln` | payload level, request/delay caps, private-target toggle, collaborator domain, body cap |
| `browser` | headless, timeout, slow-mo, private-target toggle, secret/screenshot dirs |
| `validation` | attempts, negative-control requirement, confidence threshold, delay/body caps |
| `evidence` | max bytes, encryption, storage dir |
| `report` | default format, evidence/VRT inclusion, output dir, template |
| `tech` | strict-version flag, minimum confidence |
| `kb` | encryption, storage dir |
| `dashboard` | page size, risk-score weights |
| `fingerprints` | **65** takeover service signatures |
| `gui` | default scan profile, integrations config path |

Alternate configs ship in-repo: `scanner/config.crypto.yaml`,
`scanner/config.vinted.yaml`, `scanner/configs/{app.web.com,bitso,test}.yaml`.
The `Settings` pydantic model (`scanner/core/config.py`) validates the file;
`config validate|show|export|profile|backup|preflight` CLI subcommands manage it.
Encrypted config support via `config.crypto.yaml` workflows (`db encrypt|decrypt`
for database files).

---

## 15. CLI Reference (68 top-level, 378 leaf commands)

Top-level: `scan`, `workflow`, `platform`, `config`, `db`, `report`, `serve`,
`worker`, `health`, `interactive`, `repl`, `shell`, `reference`, `tasks`, `intel`,
`validate`, `claim`, `fingerprints`, `engagement`, `program`, `team`, `tenant`,
`intelligence`, `recon`, `js`, `api`, `access`, `auth`, `vuln`, `vuln-chain`,
`auth-profile`, `baseline`, `oob`, `evasion`, `api-test`, `browser`, `tech`, `kb`,
`dashboard`, `analytics`, `quality`, `parameters`, `http`, `network`, `email`,
`web-intel`, `crawl`, `asset`, `findings`, `evidence`, `reports`, `timeline`,
`attack-paths`, `cloud`, `protocol`, `storage`, `graphql`, `historical`, `gui`,
`assess`, `schedule`, `apikey`, `queue`, `clientside`, `supplychain`,
`business-logic`, `monitor`, `hunt`.

Highlights:

- **Scan:** `scan full|recon|crawl|intelligence|takeover|report|security <module>|all|intel <graph|score|snapshot|correlate|evidence|reasoning|note|events|pipeline|summary|hypotheses|prioritize|understand|ask|correlate-context|compare|report>`
- **Platform ops:** `platform [--backup]`, `serve` (platform API server),
  `worker`, `health`, `db stats|health|backup|restore|encrypt|decrypt|purge`,
  `report dashboard|run-due|generate|template list|add`
- **Programs/tenancy:** `program init|list|show|set-status|export|scope|note|history|member`,
  `team`, `tenant`, `apikey migrate|reset`
- **Collection:** `intelligence` (23 subcommands incl. passive-dns, ssl-history,
  cloud-assets, dns, whois, cert, infra, diff, export/import), `recon`
  (ports/run/sources/import/export/import-nmap), `network`, `email`, `web-intel`,
  `crawl` (14 subcommands), `historical`
- **Analysis:** `js`, `api`, `access`, `auth`, `vuln`, `vuln-chain`, `auth-profile`,
  `baseline`, `oob`, `evasion`, `api-test`, `browser`, `tech`, `parameters`, `http`,
  `asset`, `attack-paths`, `cloud`, `protocol` (saml/oauth/token probes), `storage`,
  `graphql`, `clientside` (headless + SPA crawl), `supplychain` (sbom/scan/cve-check/
  license-check), `business-logic` (scan/idor/race)
- **Management:** `findings` (22 subcommands: lifecycle, CVSS/CWE, dedupe, promote,
  compare…), `evidence`, `reports`, `timeline`, `kb`, `dashboard`, `analytics`,
  `quality` (audit/retention/legal hold), `tasks`, `queue`, `schedule`, `monitor`,
  `hunt`, `intel`, `validate`, `claim`, `fingerprints`, `engagement`, `gui`, `assess`

Common flags: `--db`, `--config`, `--program`, `--output`, `--force`, `--authorize`.
Most active commands refuse to run without `--authorize` and an in-scope root.

---

## 16. Notifications & Integrations

- **Notify channels:** webhook, email (SMTP), local file fallback — graded by
  severity; `monitor notify` CLI; in-app notification records + GUI panel.
- **Integrations registry** (GUI + `/gui/integrations`, `/integrations` API):
  defect/ticket connectors and intel-source keys; `gui.integrations_config` points
  at the integration definitions file.
- **Cloud audits:** AWS (access-key/session-token), Kubernetes (API URL/token),
  and offline file audits (`cloud audit-aws|audit-k8s|audit-file`) — findings stored
  as cloud/security findings.
- **Supply chain:** SBOM generation, CVE scanning against GitHub/NVD feeds,
  license-policy checks (`supplychain` CLI; lockfile ecosystem auto-detection).
- **Dashboard** (self-hosted, no CDN): risk pages by role (`dashboard pages|show|risk`),
  analytics summary/trend/export (`analytics` CLI; `AnalyticsDaily/Tech/Severity` rollups).

---

## 17. Quality, Retention & Hardening

- **Quality audit** (`quality audit`): data-quality checks over stored records;
  **retention** purge (`quality retention`, `db purge`) honoring **legal holds**
  (`quality hold add|release|list`, `LegalHold` entity).
- **Accuracy engine:** second-pass verification and false-positive history
  (`FingerprintHistory`, `fp_history`).
- **API hardening:** rate limiting, request/body caps per section, API-key hashing
  and rotation, JWT verification, audit logging of logins and security events.
- **Observability:** Prometheus `/metrics`, health endpoints (CLI + API + GUI),
  worker/task heartbeats, structured activity log streamed to the GUI log dock.
- **Encrypted stores:** optional encrypted config/evidence/KB (`*.encrypt` knobs,
  `db encrypt/decrypt`).

---

## 18. Deployment

- **Docker:** `deploy/Dockerfile`; `deploy/docker-compose.yml` (scanner + worker +
  redis + nginx, named volumes `scanner-data`/`redis-data`) and
  `deploy/docker-compose.prod.yml` (adds PostgreSQL).
- **CI** (`.github/workflows/ci.yml`, Python 3.12/3.13): `pip install -r
  requirements.lock` + editable install; blocking `ruff check scanner tests`;
  advisory mypy; full pytest; `compileall`; `alembic upgrade head --sql` sanity;
  `config validate`; real-Chromium browser smoke (`scripts/browser_smoke.py`);
  distributed smoke (`scripts/distributed_smoke.py`); Docker build + `--help` smoke.
- **Scripts:** `scripts/` (smoke tests, helpers), `migrations/` (Alembic),
  `book/` + `diagrams/` + `docs/` (guides, specs 01–40 in `docs/specs/`,
  `docs/SPEC-ROADMAP.md`, design mockups in `mockup-ai-handoff/`).
- Entry points: `takeover-scanner` console script (`scanner.main:cli`),
  `python -m scanner.main`, `python -m scanner.main gui`.

## 19. Dependencies

Core (`pyproject.toml`): fastapi, uvicorn, sqlalchemy ?2, alembic, reportlab,
playwright, passlib[bcrypt], cryptography, PyJWT, httpx, dnspython, pydantic,
jinja2, click, rich, PyYAML, psycopg[binary] ?3.1.
`requirements.txt` additionally pins `requests`.
Optional extras: `sso` (signxml, fido2), `redis`, `otel`
(opentelemetry-sdk, prometheus-client — telemetry degrades gracefully without them),
`dev` (pytest, pytest-asyncio).
GUI (`gui/package.json`): react 18, react-dom, react-router-dom 6, zustand 4,
axios; dev: vite 5, typescript 5, eslint 8 + react plugins.

## 20. Testing

- **650 tests collected** across **82 files** in `tests/` (system Python; the
  project venv intentionally has no pytest).
- Coverage spans: scope/authorization gates, GUI API + settings ordering,
  discovery/verification/claims, crawler, JS analysis, API/access testing,
  auth/JWT, vuln candidates + active confirmation, baselines/drift, browser
  sessions, security modules (core + packs + misconfig lifecycle), findings
  lifecycle, evidence chains, reports (all 7 formats), workflows/queue/tasks/
  schedules, programs/tenancy/RBAC/API keys, intelligence graph/snapshots/
  correlations, attack paths, cloud audits, hunt sessions, migrations (schema v40),
  and end-to-end scan flows.
- Lint gate: `ruff check scanner tests` (blocking). Type check: mypy advisory.

## 21. End-to-End Lifecycle

1. **Scope** — root admitted only if in `scope.allow`; authorization record checked.
2. **Discover** — passive sources + DNS brute-force + permutations + SAN promotion ? candidate subdomains.
3. **Verify** — CNAME/HTTP checks against 65 fingerprints; claims issued where supported.
4. **Recon enrich** — ports, DNS history, whois, certs, passive DNS, SSL history, cloud assets.
5. **Crawl & collect** — professional crawl (robots/sitemap/JS), endpoints, params, forms, JS files/secrets.
6. **Analyze** — HTTP analysis, tech detection, parameter intel, network/email/web intel, access matrix, auth/JWT flows.
7. **Assess** — 57 security modules + vuln candidates; active confirmation with OOB/differential evidence.
8. **Validate** — repeat runs with negative controls; confidence scoring; false-positive reduction.
9. **Manage** — promote to findings; CVSS/CWE, assignment, comments, evidence chaining, dedupe.
10. **Report** — 7 formats, templates, executive reports, signed/approved delivery; monitor schedules re-run and diff for regressions.
