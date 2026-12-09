# Subdomain Takeover Scanner — Feature Reference

A professional, self-hosted, offline-capable **Subdomain Takeover detection and
management platform** for bug-bounty / enterprise security teams. Pure Python 3.13,
stdlib-first with a pinned professional stack for the heavy paths. No external
SaaS dependency is required to run: the dashboard is self-hosted (no CDN), AI has a
local heuristic fallback, and notifications/integrations degrade to local files.

> **Legal gate:** `scope.py` hard-fails any scan whose root is not in
> `scope.allow`. `config.yaml` ships with `scope.allow: [example.com]` — **edit it
> to a real in-scope root** and start with `--passive` before any live use.

---

## 1. At a Glance

| Area | Built |
|------|-------|
| Modules | **30+** (`scanner/**`) + `config.yaml` |
| Database entities | **139** (SQLAlchemy 2.0 ORM, schema v30) |
| Fingerprint signatures | **65** (YAML, extensible) |
| Report formats | **7** (JSON, CSV, Markdown, HTML, XML, SARIF, PDF) |
| CLI groups | **42** (`scan`, `workflow`, `program`, `intelligence`, `recon`, `api`, `access`, `auth`, `vuln`, `browser`, `js`, `http`, `network`, `email`, `web-intel`, `crawl`, `security` under `scan`, `config`, `db`, `report`, `reports`, `findings`, `evidence`, `timeline`, `attack-paths`, `cloud`, `storage`, `graphql`, `historical`, `serve`, `worker`, `tasks`, `platform`, `health`, `interactive`, `engagement`, `fingerprints`, `claim`, `validate`, `intel`, `assess`, `gui`) |
| REST API | FastAPI + framework-agnostic router, API-key/JWT, RBAC, rate limit |
| Tests | **347 passing** |
| External services required | **none** (offline-capable; external intel is opt-in) |

> **Current state (Spec 22 complete + Spec 21 + Spec 20 + Spec 19 + Spec 18 + Spec 17 + Spec 16 + Spec 15 + Spec 14 + Spec 13 + Spec 12 + Spec 11 + Spec 10 + Spec 09 + single-node production hardening + Spec 06 + Spec 05 + Spec 04 + Web Content + Professional Crawler + Recon Engine):** schema v30,
> modular workflow engine, Security Checks V2, full Attack Surface Intelligence,
> application inventory, queue/async-worker collection, binary-safe PDF
> intelligence export, network discovery, email/domain metadata intelligence,
> web content intelligence, HTTP security analysis with baselines/diffs,
> JavaScript endpoint/secret/source-map analysis, vulnerability research
> assistance (XSS/injection/SSRF/upload/traversal/redirect, evidence-driven
> with negative controls; modular injection framework covering SQL/NoSQL/command/
> SSTI/LDAP/XXE via `vuln inject`), vulnerability validation (reproduction, replay,
> confidence scoring, false-positive reduction, dedupe, finding promotion),
> finding management (CVSS 3.1/4.0 + CWE severity, lifecycle transitions,
> assignment, comments, evidence links, dedupe, audit timeline),
> browser automation (sessions, login, interception,
> DOM/screenshot, recording/replay), and a full Target Intelligence dashboard.

---

## 1a. Current Platform — Spec 22 Delivery

### Attack Surface Intelligence (Spec 22)
- Program-scoped collection, normalization, scoring, relations, timeline, graph,
  change diff, and source attribution.
- Sources: DNS, crt.sh, TLS/HTTP, local tech signatures, crawl/JS/API collectors,
  and opt-in VirusTotal/Shodan/Censys/SecurityTrails via `--external`.
- CLI: `intelligence run|collect|show|score|graph|changes|report|dns|whois|targets|
  applications|cert|infra|crawl|apis|neighbors|diff|export|import`.
- API: `/api/intelligence/*` including records, assets, graph, changes, scores,
  report, targets, applications, WHOIS, DNS, certificates, infrastructure, web, JS,
  APIs, neighbors, and diff.
- Dashboard: full Target Intelligence pages for domains, DNS, certificates,
  technologies, applications, APIs, JavaScript, graph, timeline, and risk ranking.
- Collection uses the durable DB queue + async worker by default; `--no-queue`
  falls back to direct async collection.
- PDF intelligence reports are binary-safe (`%PDF...`).

### Network Intelligence
- Enterprise TCP discovery plus optional UDP probes, banner grabbing, protocol
  detection, TLS analysis, version extraction, service fingerprinting, and
  explainable network exposure scoring.
- Components live in `scanner/platform/network/`: `port_scanner.py`,
  `service_detector.py`, `banner.py`, `protocols.py`, `network_risk.py`,
  `scanner.py`.
- Stores `NetworkAsset`, `PortScan`, `NetworkService`, `BannerEvidence`,
  `ServiceVersion`, `NetworkExposure`, `PortObservation`,
  `ServiceFingerprint`, and `NetworkTimeline`; relations feed the graph and
  risk scoring.
- CLI: `network scan|services|exposures` and legacy `recon ports`;
  API: `/api/network/*`; workflow module: `network`.
- Config: `network_enabled`, `network_timeout`, `network_max_hosts`,
  `network_max_ports`, `network_ports`, `udp_enabled`, `network_udp_ports`.

### Email and Domain Metadata Intelligence
- Correlates RDAP registration facts with MX routing, SPF, DKIM selectors,
  DMARC policy, BIMI, mail-provider attribution, and hosting metadata.
- Persists `EmailInfrastructure`, `DomainMetadata`, `WhoisHistory`, and
  `MailSecurityFinding`; WHOIS history is recorded only when registration facts
  change. Findings feed risk scoring and reports.
- CLI: `email scan|infrastructure|findings|metadata|history`;
  API: `/api/email/*`; workflow module: `email`.
- Config: `email_enabled`, `email_timeout`, `email_dkim_selectors`.

### Asset Intelligence

- Enriches every target with type, owner, tags, cloud/CDN, criticality, and
  explainable reasons.
- Builds deduplicated CNAME/IP/certificate/technology relationships and
  queryable asset history.
- Passive cloud inference from CNAME, certificate issuer, and IP metadata.
- JSON/CSV graph export and asset snapshot evidence.
- CLI: `asset list|show|tag|criticality|relations|history|export`;
  API: `/api/assets`, `/api/assets/relations|history|export|enrich`;
  dashboard Asset Intelligence section.

### Advanced Reconnaissance Engine

- Passive sources: crt.sh, Anubis, RapidDNS, BufferOver, Wayback CDX, URLScan,
  HackerTarget, mnemonic DNS history, and local cache.
- Active sources: resolver wordlist, permutation expansion, vhost probing,
  ASN→IP mapping, and TLS SNI checks.
- Passive cloud discovery infers cloud/CDN providers from DNS and local asset
  history; every result keeps source, timestamp, and confidence.
- Full mode adds opt-in technology enrichment and authorization-gated port
  scanning; results carry source provenance and confidence.
- Parallel source execution, per-source enable/disable toggles, top-20 TCP
  connect scans with `recon_rate`, egress-guard enforcement, nmap
  XML/grepable import, confidence merge, and run-to-run diff manifests.
- Evidence export writes a reproducible job manifest, raw JSON per source, and
  a run diff.
- Queue submission via `recon run --queue` or `queue: true` in the API.
- Persists `ReconSource`, `ReconResult`, `IpAsset`, and `TechHit` records with
  graph and timeline integration.
- CLI: `recon run|sources|import|import-nmap|export`; API:
  `/api/recon/jobs|results|run|import-nmap|export`; workflow module: `recon`.
- Config: `recon_mode`, `recon_port_scan`, `recon_rate`, `recon_top_ports`,
  `recon_enrich`, `recon_enabled_sources`, `recon_disabled_sources`.

### Web Content Intelligence
- Collects `robots.txt` allow/disallow rules, hidden directories, and sensitive
  locations; `sitemap.xml` URLs with priority/last-modified/change tracking;
  favicon hashes with technology and related-domain fingerprints; framework,
  CMS, JavaScript-framework, and server detection; and GET/POST/API/hidden
  parameters classified as authentication, file, redirect, ID, search, or other.
- Persists `WebParameter`, `RobotsEntry`, `SitemapURL`,
  `FaviconFingerprint`, and `TechnologyStack`; sensitive parameters and robots
  locations feed risk scoring and reports.
- CLI: `web-intel scan|parameters|robots|sitemap|favicons|technologies`;
  API: `/api/web/*`; workflow module: `web`.
- Config: `web_intel_enabled`, `web_intel_timeout`,
  `web_intel_max_sitemap_urls`, `web_intel_fetch_favicon`.

### Professional Web Crawler
- Job-backed async crawler with canonical URL deduplication, priority
  queueing, depth/host caps, robots respect, sitemap seeds, concurrent
  fetching, auth-aware encrypted sessions, and optional Playwright rendering.
- Extracts links, forms, query/body/hidden parameters, JavaScript files,
  response evidence, DOM snapshots, and crawl graph exports; stores `CrawlJob`,
  `CrawlUrl`, `CrawlParam`, `CrawlForm`, and encrypted `CrawlSession` records.
- Robots overrides are audit-logged; cookies are never written to crawl rows.
- CLI: `crawl run|import|jobs|urls|graph|params|forms`; API:
  `/api/crawl/jobs|urls|graph|params|forms` and POST `/api/crawl/run`; workflow
  module: `crawl`.
- Config: `crawl_enabled`, `crawl_max_pages`, `crawl_max_depth`,
  `crawl_max_hosts`, `crawl_concurrency`, `crawl_timeout`,
  `crawl_respect_robots`, `crawl_render_js`.

### HTTP Security Analysis
- Consumes crawl responses and evaluates missing/weak CSP, HSTS, X-Frame-Options,
  Referrer-Policy, Permissions-Policy, CORS wildcard/credential reflection,
  cookie Secure/HttpOnly/SameSite, sensitive-path cache, stack/framework/debug/
  version-banner leakage, and external/auth redirect behavior.
- Stores `HttpObservation`, `HttpBaseline`, and `HttpDiff` records with sanitized
  request/response evidence; Authorization/Cookie/Set-Cookie values are hashed.
- CLI: `http analyze|diff`; API: `GET /api/http/observations`, POST
  `/api/http/analyze`; dashboard headers/CSP panels show HTTP observations.
- Config: `http_timeout`, `http_max_body`, `http_full_capture`,
  `http_screenshots`, `egress_guard`, `allow_private`, `verify_ssl`,
  `user_agent`.

### Security Checks V2
- Modular engine with independent `auth`, `authz`, `misconfig`, `disclosure`,
  `headers`, `tls`, `csp`, and `cors` checks.
- Persists check definitions, runs, evidence, findings, recommendations, rules,
  and attachments.
- CLI: `scan security <module|all>`.
- API: `/api/security/modules|runs|evidence|findings|run`.
- Workflow integration with persistent skip/force behavior.

### Workflow Engine
- Persistent, resumable modules: `recon`, `crawl`, `network`, `email`, `web`,
  `intelligence`, `takeover`, `security`, `report`, `full`.
- State is stored per program/root/module in `Meta`; completed modules are skipped
  unless `--force`.
- CLI: `workflow status` and `scan <module>`; legacy scan remains `scan full`.

### Platform Hardening Included
- Schema v19 with Alembic baseline.
- Persistent JWT secret and hashed API keys with legacy upgrade path.
- DB-backed queue and async worker with heartbeat/graceful shutdown.
- Report content signing, Jinja autoescape, dashboard autoescape.
- Per-engagement config, retention, encryption at rest, CI, Docker, SBOM,
  observability, SSO/WebAuthn, tasks/scheduler, and distributed worker support.

---

## 2. Module Map (`scanner/`)

| Module | Responsibility |
|--------|----------------|
| `main.py` | CLI (click) + scan orchestration (`scan_root`) |
| `scope.py` | Legal scope gate (allow/exclude, hard-fail) |
| `config.py` | pydantic config, validation, profiles, version store |
| `config.yaml` | 65 fingerprints + settings + scope |
| `discovery.py` | Passive + active subdomain enumeration |
| `resolver.py` | DNS resolution + CNAME chain (dnspython) |
| `fingerprints.py` | Signature DB, matching, validation, versioning |
| `verifier.py` | HTTP/TLS verification, FP reduction, evidence |
| `tls.py` | TLS/cert analysis (cryptography) |
| `risk.py` | Risk scoring (confidence × impact × exploitability) |
| `screenshots.py` | Playwright headless evidence capture |
| `queue.py` | Priority queue, stats, progress, retry/backoff |
| `state.py` | Resumable checkpointing (atomic writes) |
| `metrics.py` | Prometheus counters + exporter server |
| `report.py` | 7-format reporting + executive + compare |
| `assets.py` | Asset inventory, criticality, grouping, risk rank |
| `monitor.py` | Change detection (`diff`) + `ScanScheduler` |
| `notify.py` | Slack/Discord/webhook/email notifications |
| `plugins.py` | Entry-point + custom-YAML fingerprint plugins |
| `db.py` | SQLAlchemy ORM (92 entities, schema v17) + `Database` facade |
| `auth.py` | bcrypt, JWT, API keys, RBAC, TOTP, lockout, reset |
| `orgs.py` | Orgs/teams/projects multi-tenancy |
| `api.py` | FastAPI app + router, rate limit, security headers |
| `web.py` | Self-hosted HTML dashboard (no CDN) |
| `ai.py` | OpenAI-compatible client + heuristic fallback |
| `integrations.py` | GitHub/Jira/Slack/webhook/SIEM connectors |
| `worker.py` | Distributed job worker + health |
| `audit.py` | JSONL audit log + rotating structured logger |
| `findings.py` | Finding lifecycle workflow, comments, timeline, board |
| `resources.py` | CPU/memory monitor + adaptive concurrency |
| `alerts.py` | Internal rule-based alert engine |
| `sanitize.py` | Input/output sanitization helpers |
| `workflow/` | Persistent modular workflow engine (`recon`, `crawl`, `network`, `email`, `intelligence`, `takeover`, `security`, `report`, `full`) |
| `security/` | Security Checks V2 engine and independent modules |
| `platform/` | API, auth, DB, intelligence, WHOIS/domain RDAP, email/domain metadata, `network/` port and service discovery, DNS, web/API/JS collectors, vulnerability research, vulnerability validation, browser automation, queue, reporting, external intel |

---

## 3. Scanning Engine

- **Scope enforcement** (`scope.py`) — legal gate; out-of-scope roots hard-fail.
- **Discovery** (`discovery.py`) — passive sources (public logs) + active
  enumeration (wordlist, recursive), wildcard detection.
- **Resolution** (`resolver.py`) — A/AAAA/CNAME chain via dnspython, retries,
  per-request delay, proxy support.
- **Fingerprint matching** (`fingerprints.py`, `config.yaml`) — **36 signatures**
  (GitHub Pages, S3, Azure, GCP, Heroku, Netlify, Vercel, Firebase, Fastly,
  Shopify, Tumblr, WordPress, Ghost, Zendesk, Intercom, Readme, Statuspage,
  Unbounce, Helpjuice, Tilda, Webflow, Cargo, Bitbucket, etc.). `Fingerprint.version`
  + `validate()`; `FingerprintDB.validate_all/version/build`.
- **Verification** (`verifier.py`) — multi-signal (body + status + hash + header +
  redirect), 3 retries honoring `Retry-After` (capped), redirect-chain capture,
  classifies `vulnerable` / `needs_manual_verification` / `not_vulnerable` /
  `no_fingerprint_match`, captures evidence (first 2000 bytes), optional TLS +
  screenshot, semaphore-bounded concurrency.
- **False-positive reduction** — wildcard DNS downgrade, CDN hints
  (cloudflare/akamai/fastly/cloudfront/incapsula/sucuri), parking hints
  (domain-for-sale/sedo/godaddy), default-page hints (nginx/apache); any FP signal
  on a `vulnerable` result downgrades to manual review.
- **Queue & control** (`queue.py`) — `ScanStats` (total/completed/failed/
  in_progress, `progress_pct`, `remaining`, `elapsed`), prioritization,
  `max_hosts` cap, `on_progress` callback, `RetryableError` retry pass with
  exponential `retry_delay`.
- **Resumable state** (`state.py`) — per-host checkpointing with atomic writes;
  `--no-resume` to start fresh.
- **Resource control** (`resources.py`) — `ResourceMonitor` (stdlib CPU/memory),
  `AdaptiveConcurrency` (failure-rate driven), `Worker.health()`.

---

## 4. Risk Scoring (`risk.py`)

`score(result)` computes `confidence` (high 90 / medium 60 / low 30), `impact`
(80 for high-impact services, else 50), `exploitability` (85 high-confidence else
45), `priority` = 0.4·conf + 0.35·impact + 0.25·exploitability, and `severity`
(≥85 critical, ≥70 high, ≥50 medium, ≥30 low, else informational). `enrich`
attaches the risk block to every result.

---

## 5. Evidence

- **TLS analysis** (`tls.py`) — issuer/subject/validity, **expired**,
  **self_signed**, SAN list, **mismatch** (incl. wildcard), **weak_tls**
  (SSLv2/3, TLSv1/1.1), `tls_version` (cryptography + stdlib ssl).
- **Screenshots** (`screenshots.py`) — Playwright headless Chromium full-page PNG
  under `reports/screenshots/`, gated by `enable_screenshots`, only for
  vulnerable/manual results.

---

## 6. Reporting (`report.py`)

`save(roots, results, elapsed)` writes timestamped files in **7 formats**:
JSON, CSV, Markdown, HTML, XML (escaped), **SARIF 2.1.0** (CI code-scanning),
**PDF** (reportlab, optional). `save_executive()` adds a non-technical summary;
`compare()` reports added/removed/changed/new-risk between runs. Summary block:
total / candidates / confirmed / manual / elapsed.

---

## 7. Asset Inventory (`assets.py`)

File-backed `reports/assets.json` with per-subdomain records (first_seen,
last_seen, cname_chain, service, status, severity, provider), domain tags/owner,
history log, criticality levels, classification, grouping, notes, relationships,
and `risk_rank()` (severity × criticality). Gated by `enable_assets`.

---

## 8. Monitoring & Alerting

- **Change detection** (`monitor.py`) — `diff(root, results)` reports **added**,
  **removed**, **new_takeover_risk**, **changed** hosts; JSONL timeline + snapshot
  update. `ScanScheduler` provides persistent interval schedules (`due`,
  `next_run`, `unschedule`).
- **Alert engine** (`alerts.py`) — `AlertEngine.evaluate_event` (new/reappeared →
  high, changed → medium) and `evaluate_results` (confirmed high/critical →
  critical); `Alert` table, `list_alerts`, `acknowledge`.

---

## 9. Notifications & Integrations

- `notify.py` — Slack, Discord, generic webhook, email (SMTP STARTTLS + login);
  failures audited, never fatal. Gated by `enable_notify`.
- `integrations.py` — GitHub Issues, Jira, Slack, generic webhook, SIEM/Splunk HEC;
  each audited and fault-tolerant, always persists a local JSON copy under
  `reports/integrations/`.

---

## 10. Metrics (`metrics.py`)

`Metrics` tracks counters (subdomains_discovered, candidates_checked,
confirmed_total, manual_review_total, resolve_failures, http_429_total) + a
scan-duration gauge; `render()` emits Prometheus text; `serve_metrics(port)`
runs a background threaded HTTP server at `/metrics`, wired to `--metrics-port`
and shut down after the scan.

---

## 11. Plugin System (`plugins.py`)

`load_fingerprint_plugins()` reads installed entry points in the
`subdomain_takeover_plugins` group; `load_custom_fingerprints(path)` loads extra
YAML; `merge(base, extra)` combines DBs. Wired via `--custom-fingerprints`.

---

## 12. Database (`core/db.py`)

**SQLAlchemy 2.0 ORM, 92 entities, schema v17:**
`Domain`, `Subdomain`, `Scan`, `Finding`, `FindingComment`, `FindingEvent`,
`Fingerprint`, `User`, `Role`, `AuthSession`, `PasswordReset`, `Report`,
`Notification`, `Org`, `Team`, `Project`, `Membership`, `Job`, `Meta`, `Alert`,
`WorkerNode`, `LoginHistory`, `ApiKeyMeta`, `EvidenceAttachment`, `ReportMeta`,
`Tenant`, `TenantUsage`, `FingerprintHistory`, `AlertRule`, `Task`, `TaskRun`,
`Schedule`, `SsoConfig`, `WebAuthnCredential`, `IntelCache`, `Organization`,
`Program`, `ScopeRule`, `ResearchNote`, `ProgramHistory`, `ProgramMember`,
`IntelligenceRecord`, `WhoisRecord`, `NetworkAsset`, `PortObservation`,
`ServiceFingerprint`, `NetworkTimeline`, `PortScan`, `NetworkService`,
`BannerEvidence`, `ServiceVersion`, `NetworkExposure`, `EmailInfrastructure`,
`DomainMetadata`, `WhoisHistory`, `MailSecurityFinding`, `WebParameter`,
`RobotsEntry`, `SitemapURL`, `FaviconFingerprint`, `TechnologyStack`, `DnsRecord`, `CertRecord`, `TechHit`, `AssetRelation`,
`AssetTimeline`, `IntelligenceScore`, `Target`, `DnsCache`, `IpInfo`, `WebUrl`,
`CrawlJob`, `CrawlUrl`, `CrawlParam`, `CrawlForm`, `CrawlSession`,
`JsFile`, `ApiEndpoint`, `TechSignature`, `SecurityCheck`, `SecurityCheckRun`,
`SecurityEvidence`, `SecurityFinding`, `SecurityRecommendation`, `SecurityRule`,
`CheckResult`, `SecurityEvidenceAttachment`.

- **Indexes** on hot columns (subdomains, findings, scans, users, jobs, alerts).
- **Dialects**: SQLite (default) and **PostgreSQL/MySQL** via URL with connection
  pooling (`pool_size`, `pool_pre_ping`, `pool_recycle`).
- **Schema versioning**: `Meta` table + `schema_version()` (`SCHEMA_VERSION = "15"`).
- **Integrity**: `integrity_check()` (SQLite `PRAGMA integrity_check`; server
  `SELECT 1`).
- **`Database` facade**: domain/scan/subdomain/finding writers, `stats`,
  `severity_distribution`, `provider_distribution`, `list_domains`,
  `list_findings` (filter+paginate), `get_finding`, `list_scans`,
  `list_subdomains`, `record_report`/`list_reports`, `list_users`,
  `enqueue_job`/`claim_job`/`finish_job`/`list_jobs`/`get_job`, `health_check`,
  `vacuum`, `purge_old_scans`, `backup`/`restore`, `close`.

---

## 13. Auth & Security (`auth.py`)

- **Password hashing** — passlib bcrypt.
- **API keys** — `sk_` + 32-byte urlsafe token.
- **JWT sessions** — PyJWT HS256, 12h expiry; DB-backed `AuthSession`
  (create/revoke/list/valid).
- **RBAC** — roles admin (`*`), operator, viewer; `has_permission`/`require`,
  plus **custom roles + permission editor** (`Role` table, `create_role`,
  `set_role_permissions`, DB-backed grants).
- **Password policy** — 12+ chars, upper/lower/digit/symbol.
- **Password expiration** — `PASSWORD_MAX_AGE_DAYS` (90), `password_expired`,
  login blocked when expired.
- **TOTP 2FA** — RFC 6238 (stdlib), enroll/verify/disable, 2FA-aware login.
- **Account lockout** — 5 failures → 15 min.
- **Password reset** — `PasswordReset` table, `request_reset` + `reset_password`.
- **Sanitization** (`sanitize.py`) — `sanitize_text`, `sanitize_filename`,
  `sanitize_html`, `redact_secrets`, `safe_host`.

---

## 14. Multi-Tenancy (`orgs.py`)

ORM-backed `create_org`, `create_team`, `create_project`, `add_member`,
`projects_for_org` over `Org/Team/Project/Membership`.

---

## 15. REST API (`api.py`)

FastAPI app (`create_app`, version 0.5) with auto OpenAPI docs at `/docs`, plus a
framework-agnostic `API` router for tests. API-key auth, RBAC permission
dependencies, **fixed-window rate limiting** (120 req/60s per key → 429),
pagination + filtering, audit hooks, **security-headers middleware** (nosniff,
DENY, no-referrer, CSP, HSTS, no-store) and standardized `{ok, error}` envelopes.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/login` | none | Username/password → JWT |
| GET | `/api/version` | none | Name/version/api versions |
| GET | `/api/health` | none | Liveness |
| GET | `/api/stats` | key | Counts |
| GET | `/api/severity` | key | Severity distribution |
| GET | `/api/providers` | key | Provider distribution |
| GET | `/api/domains` | key | Domains (paginated) |
| GET | `/api/assets` | key | Subdomains (filter, paginated) |
| GET | `/api/findings` | key | Findings (filter, paginated) |
| GET | `/api/findings/{id}` | key | Single finding + evidence |
| GET | `/api/scans` | key | Scans (filter, paginated) |
| POST | `/api/scans` | `scan:run` | Enqueue scan → 202 + job_id |
| GET | `/api/reports` | key | Report records (paginated) |
| GET | `/api/audit` | `scan:read` | Recent audit events |
| POST | `/api/webhook` | key | Inbound webhook receiver |
| GET | `/api/network/*` | key | Services, scans, exposures, banners |
| GET | `/api/email/*` | key | Infrastructure, findings, metadata, WHOIS history |
| POST | `/api/email/scan` | `scan:run` | Collect email/domain metadata |
| GET | `/api/recon/ports` | key | Network assets, port observations, service fingerprints, network timeline |
| GET | `/api/recon/export` | key | Recon manifest, raw source JSON, and run diff |
| GET | `/api/crawl/graph` | key | Crawl URL graph nodes and seed edges |
| GET | `/api/intelligence/*` | key | Records, assets, graph, changes, scores, report, targets, applications, WHOIS, DNS, certs, infra, web, JS, APIs, neighbors, diff |
| GET | `/api/security/*` | key | Modules, runs, evidence, findings |
| POST | `/api/security/run` | `scan:run` | Execute Security Checks V2 modules |
| GET | `/api/workflow/*` | key | Workflow state and module execution |
| GET | `/dashboard` | key | Self-hosted dashboard |

`serve(app, host, port)` runs uvicorn (`--serve`).

---

## 16. Web Dashboard (`web.py`)

Self-contained, **self-hosted, zero CDN** (air-gap safe) HTML with inline SVG
charts. Sections: Overview, Attack Surface Intelligence, Domains, DNS,
Certificates, Technologies, Applications, WHOIS, Email, Network, APIs, JavaScript, Intelligence Graph,
Timeline, Risk Ranking, Workflows, Security Checks V2, Findings, Scans, Assets,
Reports, Users, Roles, Settings. `render(db)` / `save(db, path)`; wired to
`--dashboard` and `/dashboard`.

---

## 17. AI Intelligence (`ai.py`)

OpenAI-compatible chat client (configurable endpoint/model/key via config or
`OPENAI_API_KEY`/`OPENAI_BASE_URL`). `summarize`, `explain`, `prioritize` — each
with a deterministic **heuristic fallback** so it works with no API key.

---

## 18. Distributed Worker (`worker.py`)

`Worker.run_once()` claims one queued job, runs the async runner, marks
done/failed with a summary; `run_until_empty(max_jobs)` drains the queue;
`health()` reports processed/failed/last_error/healthy. `POST /api/scans`
enqueues jobs for multi-worker distribution.

---

## 19. Audit & Logging (`audit.py`)

`AuditLog.write(event, **fields)` appends timestamped JSONL (thread-locked) with
rotation + `count()` + `tail()` (powers `GET /api/audit`).
`StructuredLogger` writes rotating JSON logs with `close()`.

---

## 20. Configuration (`config.py`, `config.yaml`)

pydantic `Config` (settings/scope/fingerprints) with `load_config`,
`validate_config`, `SCAN_PROFILES`/`ENVIRONMENT_PROFILES`, `apply_profile`,
`export_config`, `backup_config`, and **`ConfigVersionStore`**
(save/list/restore with pre-restore backup). Settings include concurrency,
delays/timeouts, DNS retries, resume, passive-only, TLS/risk/assets/monitor/notify
toggles, recursive, screenshots, report dir, audit log, speed, proxy, checkpoint
interval, notify config, network discovery, and email/DKIM settings.

---

## 21. CLI (`main.py`)

40 command groups: `scan` (legacy full scan is `scan full`; modules are
`recon|crawl|network|email|intelligence|takeover|security|report|full`), `workflow`
(status/module runs), `program`, `intelligence`, `recon`, `api`, `access`, `auth`, `js`, `http`, `network`, `email`, `config`, `db`, `report`,
`serve`, `worker`, `tasks`, `platform`, `health`, `interactive`, `engagement`,
`fingerprints`, `claim`, `validate`, `intel`, `assess`, and `gui`.
`email` exposes `scan|infrastructure|findings|metadata|history`.
`scan security` exposes `auth|authz|misconfig|disclosure|headers|tls|csp|cors|all`.

---

## 22. Deployment

- **`Dockerfile`** — Python 3.13, non-root, healthcheck, Playwright.
- **`docker-compose.yml`** — scanner + worker services.
- **`scripts/backup.sh`**, **`scripts/restore.sh`**.
- **`requirements.txt`** — pinned stack.
- Server mode `--serve`; metrics `--metrics-port`; backup via `platform --backup`.

---

## 23. Dependencies

`fastapi`, `uvicorn`, `sqlalchemy`, `alembic`, `pydantic`, `httpx`, `dnspython`,
`cryptography`, `PyJWT`, `passlib[bcrypt]`, `reportlab`, `playwright`, `jinja2`,
`click`, `rich`, `pyyaml`, `pytest`, `pytest-asyncio`.

---

## 24. Testing

**347 passing** (`python -m pytest -q`), including the current browser-automation, vulnerability-research, production-hardening, authentication-security, access-control,
API testing, JavaScript, network, email, web content, and Security Checks V2
suites. `tests/mock_server.py` provides a real local HTTP server and
`tests/fixtures/` holds offline fixtures.

| Suite | Covers |
|-------|--------|
| `test_phase1`–`test_phase12` | Foundation, scanning, reporting, DB, auth, API, dashboard, workers, validation, hardening, SSO, packaging |
| `test_workflow.py` | Persistent modular workflow engine and skip/force behavior |
| `test_security_v2.py` | Security Checks V2 evidence, findings, persistence, skip/force |
| `test_module22.py` | Intelligence normalization, scoring, graph, changes, applications, PDF bytes, queued collection, external opt-in |
| `test_intel_engine.py` | DNS diff, infrastructure classification, cert/neighbor/change intelligence |
| `test_domain_intel.py` | RDAP/WHOIS collection, persistence, scope rejection, schema version |
| `test_network_intel.py` | Port/service collection, TLS metadata, graph relations, scope rejection |
| `test_network_components.py` | Protocol detection, risk scoring, connector-based port scanning |
| `test_email_intel.py` | MX/SPF/DKIM/DMARC/BIMI collection, findings, metadata, WHOIS history, API routes, scope rejection |
| `test_web_content_intel.py` | Robots, sitemap, favicon, technology, parameter collection, API routes, CLI, scope rejection |
| `test_crawl_engine.py` | Canonicalization, priority, robots, job-backed crawl, params/forms/evidence, API, CLI, encrypted sessions, scope rejection |
| `test_evidence_store.py` | Hashing, encryption at rest, hash-chain linkage, tamper detection, redaction, export bundle, finding roundtrip, API |
| `test_bugcrowd_report.py` | VRT mapping, severity reasoning, redaction, md/html/json render, custom templates, evidence embedding, API |
| `test_tech_engine.py` | Signature detection, version extraction, strict_version, risk/recommendation, asset linking, custom rules, API |
| `test_knowledge_base.py` | Encrypted CRUD, search/filter, link/attach, update/delete, export/import roundtrip, API |
| `test_automation_engine.py` | DAG validation, cycle detection, dependency order, create/run, resume, report step, schedule, API |
| `test_dashboard.py` | Page registry, explainable risk score, read-model pagination/search, RBAC denial, HTML render, API |
| `test_analytics.py` | Daily aggregation, idempotency, summary metrics, trend, JSON/CSV export, API |
| `test_quality.py` | Controls-matrix self-audit, legal-hold CRUD, purge skips held programs, `--no-hold`, API |
| `test_attack_surface.py` | Normalization, dedupe, complete source-attributed picture, intelligence API |

---

## 25. End-to-End Scan Lifecycle

1. `load_config` validates YAML → `Config`.
2. Build `AuditLog`, `Report`, `Scope`, `FingerprintDB` (+ plugins/custom).
3. `scope.enforce(root)` legal gate.
4. Wildcard detect → `discover` (passive+active) → metrics.
5. Resume check → `ScanQueue.run` resolves records (retry pass on failures).
6. `Verifier.run` verifies candidates (HTTP + TLS + screenshots) + FP reduction.
7. `risk.enrich` scores findings.
8. Checkpoint, asset inventory, monitor diff, alerts, notifications.
9. Persist to DB (domains/scans/subdomains/findings).
10. Write 7 report formats; optional dashboard/API/metrics.

---

## 26. Quick Reference

- **Status**: `vulnerable`, `needs_manual_verification`, `not_vulnerable`,
  `no_fingerprint_match`.
- **Workflow**: new → reviewing → confirmed → assigned → in_progress → fixed →
  verified → closed.
- **Severity**: informational, low, medium, high, critical.
- **Confidence**: high, medium, low.
- **Speed presets**: fast (200/0.0), normal (50/0.0), deep (10/0.5s).
- **Report formats**: JSON, CSV, Markdown, HTML, XML, SARIF, PDF.
- **API auth**: `X-API-Key` (or Bearer JWT from `/api/login`); RBAC
  admin/operator/viewer (+ custom roles); 120 req/60s.
- **Legal**: edit `scope.allow` in `config.yaml` (currently `example.com`) to a
  real in-scope root; start with `--passive`.

---

# Part B — Exhaustive Feature & API Reference

Every public class, method and function in `scanner/` with signature and behavior.
Signatures are shown as `name(args) -> return`.

## `scope.py` — Legal scope gate
| Symbol | Behavior |
|--------|----------|
| `Scope(allow, exclude)` | Build from allow/exclude root lists. |
| `Scope.is_in_scope(host) -> bool` | True if host is within an allow root and not excluded. |
| `Scope.enforce(host) -> None` | Raise `ScopeError` if out of scope (hard legal gate). |
| `ScopeError` | Raised on scope violation. |

## `config.py` — Configuration
| Symbol | Behavior |
|--------|----------|
| `Settings` | pydantic model: concurrency, delays, timeouts, DNS retries, resume, passive_only, verify_ssl, user_agent, wordlist_file, report_dir, audit_log, speed, proxy, checkpoint_every, max_retries_per_host, enable_tls/risk/assets/monitor/notify/recursive/screenshots, notify. |
| `ScopeConfig` | `allow` / `exclude` root lists. |
| `Fingerprint` | pydantic signature model (service, cname_pattern, fingerprint, http_status, confidence, body_hash, header_contains, redirect_chain, version). |
| `Config` | Top-level model: `settings`, `scope`, `fingerprints`. |
| `load_config(path) -> Config` | Load + validate YAML. |
| `validate_config(data) -> Config` | Validate a dict into `Config`. |
| `apply_profile(data, profile, kind="scan") -> dict` | Apply fast/normal/deep (or environment) profile. |
| `export_config(config, path) -> str` | Serialize config to a file. |
| `backup_config(path, dest=None) -> str` | Timestamped copy; returns backup path. |
| `ConfigVersionStore(config_path, versions_dir=None)` | Versioned history. |
| `.save_version(label="") -> str` | Snapshot current config; returns path. |
| `.list_versions() -> list[dict]` | name/path/size/modified per version. |
| `.restore(version_name) -> str` | Restore a version (backs up current first). |

## `discovery.py` — Subdomain enumeration
| Symbol | Behavior |
|--------|----------|
| `discover(root, cfg, resolver, audit) -> set[str]` | Full discovery (passive + active + recursive). |
| `passive_crtsh / passive_wayback / passive_rapiddns / passive_anubis / passive_bufferover(root, audit, timeout=20.0) -> set[str]` | Passive sources (public logs). |
| `active_bruteforce(root, wordlist, resolver, audit) -> set[str]` | Wordlist brute force. |
| `recursive_discovery(names, resolver, audit) -> set[str]` | Expand discovered names. |
| `environment_discovery(root) -> set[str]` | Common env/dev prefixes. |
| `mutate(names) / permutations(names) -> set[str]` | Name mutation/permutation. |

## `resolver.py` — DNS
| Symbol | Behavior |
|--------|----------|
| `Resolver(cfg)` | DNS resolver from config. |
| `.resolve_record(host) -> dict` | A/AAAA/CNAME record. |
| `.cname_chain(host) -> list[str]` | CNAME chain. |
| `.resolves(host) -> bool` | Resolution check. |
| `.detect_wildcard(root) -> bool` | Wildcard DNS detection. |
| `.check_propagation(host) -> dict` | Propagation check. |
| `.save_history(host, record) / .load_history(host) -> dict` | Persisted DNS history. |

## `fingerprints.py` — Signature engine
| Symbol | Behavior |
|--------|----------|
| `Fingerprint(service, cname_pattern, fingerprint, http_status, confidence, body_hash=None, header_contains=None, redirect_chain=None, version="1.0")` | One signature. |
| `.cname_matches(target) -> bool` | CNAME pattern match. |
| `.validate() -> list[str]` | Signature self-validation errors. |
| `FingerprintDB(fingerprints)` | Signature set. |
| `.add(fp)` / `.build(service, cname_pattern, fingerprint, http_status=None, confidence="low", version="1.0", **extra) -> Fingerprint` | Add / construct. |
| `.match_cname(target) -> Fingerprint|None` / `.match_chain(chain) -> Fingerprint|None` | Match by CNAME / chain. |
| `.classify(fp, body, status, headers=None, redirect_chain=None, wildcard=False) -> str` | Classify a response. |
| `.verify_signature(fp, body, status, headers=None, redirect_chain=None) -> bool` | Full signature verification. |
| `.test_signature(service, body, status) -> bool` | Quick signature test. |
| `.validate_all() -> dict[str, list[str]]` / `.version() -> str` / `.to_template() -> list[dict]` | Validation / version / template export. |

## `verifier.py` — Verification
| Symbol | Behavior |
|--------|----------|
| `Verifier(cfg, fingerprints, audit, metrics=None)` | HTTP/TLS verifier. |
| `.check(record) -> dict` | Verify one record (multi-signal, FP reduction, evidence, TLS, screenshot). |
| `.run(records) -> list[dict]` | Semaphore-bounded concurrent verification. |

## `tls.py` — TLS analysis
| Symbol | Behavior |
|--------|----------|
| `analyze(host, timeout=10.0) -> dict` | issuer/subject/validity, expired, self_signed, SAN, mismatch, weak_tls, tls_version. |

## `risk.py` — Scoring
| Symbol | Behavior |
|--------|----------|
| `score(result) -> dict` | confidence/impact/exploitability/priority/severity. |
| `enrich(results) -> list[dict]` | Attach `risk` to each result. |

## `screenshots.py` — Evidence capture
| Symbol | Behavior |
|--------|----------|
| `Screenshotter(report_dir, timeout=15.0)` | Playwright wrapper. |
| `.available() -> bool` | Whether Chromium is usable. |
| `.capture(host) -> str|None` | Full-page PNG path or None. |

## `queue.py` — Scan queue & control
| Symbol | Behavior |
|--------|----------|
| `ScanStats(total, completed, failed, in_progress, started_at, updated_at, elapsed)` | Live stats. |
| `.to_dict() -> dict` | Serialize stats. |
| `ScanQueue(hosts=[], control, failed, priorities, max_hosts=None, on_progress=None, stats)` | Priority queue. |
| `.add(host, priority=0)` / `.prioritize(mapping)` | Enqueue / bulk prioritize. |
| `.run(worker, concurrency) -> list[dict]` | Execute with concurrency + progress. |
| `.retry_failed() -> list[str]` / `.remaining() -> list[str]` | Retry pass / remaining hosts. |
| `.pause() / .resume() / .cancel()` | Control. |
| `QueueControl(paused=False, cancelled=False)` | Mutable control flags. |
| `RetryableError` | Marks a host for the retry pass. |
| `retry_delay(attempt, base=0.5, cap=120.0) -> float` | Exponential backoff. |
| `apply_speed(cfg_settings, speed) -> dict` | Apply a speed preset. |

## `state.py` — Resumable checkpointing
| Symbol | Behavior |
|--------|----------|
| `ScanState(root, report_dir)` | Per-root state file (atomic writes). |
| `.load() -> bool` / `.checkpoint()` | Load / persist. |
| `.is_done(host) -> bool` / `.mark_done(host, result)` | Completion tracking. |
| `.record(host, record)` / `.results() -> list[dict]` | Record data / read results. |

## `metrics.py` — Prometheus
| Symbol | Behavior |
|--------|----------|
| `Metrics()` | Counters + gauge. |
| `.inc(name, value=1.0)` / `.set_gauge(name, value)` | Mutate. |
| `.render() -> str` / `.save(path)` | Prometheus text / file. |
| `serve_metrics(metrics, port, host="127.0.0.1") -> ThreadingHTTPServer` | Background `/metrics` server. |

## `report.py` — Reporting
| Symbol | Behavior |
|--------|----------|
| `Report(report_dir)` | Reporter. |
| `.save(roots, results, elapsed) -> dict` | Write 7 formats; returns paths. |
| `.save_executive(roots, results, elapsed) -> str` | Non-technical summary path. |
| `.compare(previous, current) -> dict` | added/removed/changed/new-risk. |

## `assets.py` — Asset inventory
| Symbol | Behavior |
|--------|----------|
| `AssetInventory(report_dir)` | File-backed inventory. |
| `.record(root, results)` | Upsert subdomain records. |
| `.tag(host, tag)` / `.set_owner(root, owner)` / `.classify(root, host, category)` | Metadata. |
| `.set_criticality(root, host, level)` / `.add_note(root, host, note)` | Criticality / notes. |
| `.add_to_group(root, host, group)` / `.groups(root) -> dict` | Grouping. |
| `.relate(root, host, other)` | Relationships. |
| `.risk_rank(root) -> list[dict]` | Severity × criticality ranking. |

## `monitor.py` — Change detection & scheduling
| Symbol | Behavior |
|--------|----------|
| `Monitor(report_dir)` | Snapshot diff. |
| `.diff(root, results) -> dict` | added/removed/new_takeover_risk/changed + timeline. |
| `ScanScheduler(report_dir)` | Persistent schedules. |
| `.schedule(root, interval_seconds)` / `.unschedule(root)` | Manage. |
| `.due() -> list[str]` / `.next_run(root) -> float|None` | Query. |

## `alerts.py` — Alerting
| Symbol | Behavior |
|--------|----------|
| `AlertEngine(db)` | Rule engine. |
| `.evaluate_event(event) -> list[dict]` | new/reappeared→high, changed→medium. |
| `.evaluate_results(results) -> list[dict]` | confirmed high/critical→critical. |
| `.list_alerts(acknowledged=None, limit=100) -> list[dict]` / `.acknowledge(alert_id) -> bool` | Query / ack. |

## `notify.py` — Notifications
| Symbol | Behavior |
|--------|----------|
| `Notifier(cfg, audit)` | Multi-channel. |
| `.notify(finding) -> None` | Slack/Discord/webhook/email; audited, non-fatal. |

## `plugins.py` — Plugins
| Symbol | Behavior |
|--------|----------|
| `load_fingerprint_plugins(group="subdomain_takeover_plugins") -> list[Fingerprint]` | Entry-point signatures. |
| `load_custom_fingerprints(path) -> list[Fingerprint]` | Extra YAML signatures. |
| `merge(base, extra) -> FingerprintDB` | Combine DBs. |

## `db.py` — Persistence (92 entities, schema v17)
Entities: `Domain`, `Subdomain`, `Scan`, `Finding`, `FindingComment`,
`FindingEvent`, `Fingerprint`, `User`, `Role`, `AuthSession`, `PasswordReset`,
`WhoisRecord`, `NetworkAsset`, `PortObservation`, `ServiceFingerprint`,
`NetworkTimeline`, `PortScan`, `NetworkService`, `BannerEvidence`,
`ServiceVersion`, `NetworkExposure`, `EmailInfrastructure`, `DomainMetadata`,
`WhoisHistory`, `MailSecurityFinding`,
`Report`, `Notification`, `Org`, `Team`, `Project`, `Membership`, `Job`, `Meta`,
`Alert`.

`Database(path="scanner.db", echo=False)` facade:
| Method | Behavior |
|--------|----------|
| `upsert_domain(root, owner=None) -> int` / `record_scan(domain_id, summary, started_at) -> int` | Domain/scan writers. |
| `upsert_subdomain(domain_id, r)` / `record_finding(scan_id, f) -> int` | Subdomain/finding writers. |
| `stats()` / `severity_distribution()` / `provider_distribution()` | Aggregates. |
| `list_domains(limit, offset)` / `list_scans(limit, offset, domain_id=None)` / `list_subdomains(domain_id, limit, offset)` | Paginated lists. |
| `list_findings(limit, offset, severity=None, status=None, service=None)` / `get_finding(id)` | Findings. |
| `record_report(scan_id, path, fmt) -> int` / `list_reports(limit, offset)` | Reports. |
| `list_users()` / `add_user(...)` / `user_by_key(api_key)` | Users. |
| `enqueue_job(root) -> int` / `claim_job(worker)` / `finish_job(job_id, status, result)` / `list_jobs(status, limit)` / `get_job(id)` | Job queue. |
| `health_check()` / `integrity_check()` / `schema_version()` / `vacuum()` | Ops. |
| `purge_old_scans(retention_days, keep_subdomains=True) -> dict` | Retention. |
| `backup(dest) -> str` / `restore(src)` / `session()` / `close()` | Lifecycle. |

## `auth.py` — Identity & access
| Symbol | Behavior |
|--------|----------|
| `Auth(db, secret=None)` | Auth facade. |
| `.create_user(username, email, password, role="viewer") -> int` | Create user. |
| `.login(username, password, totp_code=None) -> str|None` | JWT (2FA + lockout + expiry aware). |
| `.authenticate_key(api_key)` / `.decode_token(token) -> dict|None` | Verify key / JWT. |
| `.has_permission(role, permission) -> bool` / `.require(role, permission)` | RBAC (static + custom). |
| `.create_role(name, permissions) -> int` / `.set_role_permissions(name, permissions)` | Custom roles. |
| `.enroll_totp(username) -> dict` / `.disable_totp(username)` | 2FA lifecycle. |
| `.request_reset(username) -> str` / `.reset_password(username, raw_token, new_password)` | Reset flow. |
| `.create_session` via `.list_sessions(username)` / `.revoke_session(token)` / `.session_valid(token) -> bool` | Sessions. |
| `.password_expired(user) -> bool` | Expiry check. |
| `hash_password / verify_password / new_api_key` | Primitives. |
| `generate_totp_secret / totp_now / verify_totp / totp_uri` | TOTP (RFC 6238). |
| `validate_password_policy(password) -> list[str]` | Policy errors. |

## `orgs.py` — Multi-tenancy
| Symbol | Behavior |
|--------|----------|
| `Orgs(db)` | Org/team/project manager. |
| `.create_org(name) -> int` / `.create_team(org_id, name) -> int` / `.create_project(org_id, name, root) -> int` | Create. |
| `.add_member(team_id, username, permission="viewer") -> int` / `.projects_for_org(org_id) -> list` | Membership / query. |

## `api.py` — REST API
| Symbol | Behavior |
|--------|----------|
| `RateLimiter(limit=120, window=60.0)` / `.allow(key) -> bool` | Fixed-window limiter. |
| `API(db, auth, audit=None, limiter=None)` / `.handle(method, path, headers, body) -> (int, dict)` | Framework-agnostic router. |
| `LoginRequest` / `ScanRequest` / `WebhookBody` | Request models. |
| `create_app(db, auth, audit=None, rate_limit=120, rate_window=60.0) -> FastAPI` | App with security headers + error envelopes. |
| `serve(app, host="127.0.0.1", port=8000)` | Run uvicorn. |

## `web.py` — Dashboard
| Symbol | Behavior |
|--------|----------|
| `render(db) -> str` / `save(db, path) -> str` | Self-hosted HTML (inline SVG, no CDN). |

## `ai.py` — AI (offline-capable)
| Symbol | Behavior |
|--------|----------|
| `AI(cfg=None)` / `.enabled() -> bool` | Client + gate. |
| `.summarize(findings) -> str` / `.explain(finding) -> str` / `.prioritize(findings) -> list[dict]` | Summary/explain/prioritize with heuristic fallback. |

## `integrations.py` — Connectors
| Symbol | Behavior |
|--------|----------|
| `Integrations(cfg, audit)` | Connector set. |
| `.github_issue(finding)` / `.jira_issue(finding)` / `.slack(finding)` / `.send_webhook(url, finding)` / `.to_siem(finding)` / `.file_ticket(system, finding)` | Each audited, fault-tolerant, local JSON copy. |

## `worker.py` — Distributed worker
| Symbol | Behavior |
|--------|----------|
| `Worker(db, runner, worker_id=None)` | Queue worker. |
| `.run_once() -> bool` | Claim + process one job. |
| `.run_until_empty(max_jobs=1000) -> int` | Drain queue. |
| `.health() -> dict` | processed/failed/last_error/healthy. |

## `audit.py` — Logging
| Symbol | Behavior |
|--------|----------|
| `AuditLog(path, max_bytes=10485760, backup_count=5)` | JSONL audit. |
| `.write(event, **fields)` / `.tail(limit=100) -> list[dict]` / `.count() -> int` | Write/read. |
| `StructuredLogger(name="scanner", logfile=None, level=20, max_bytes, backup_count)` | Rotating JSON logs. |
| `.debug/.info/.warning/.error(event, **f)` / `.close()` | Log levels. |

## `findings.py` — Finding workflow
| Symbol | Behavior |
|--------|----------|
| `FindingWorkflow(db)` | Lifecycle manager. |
| `.transition(finding_id, target, actor="system", note="") -> dict` | Validated state change. |
| `.assign(finding_id, assignee, actor="system", team=None) -> dict` | Assign (+team). |
| `.set_severity(finding_id, severity, actor, reason="")` / `.set_remediation(finding_id, text, actor)` | Severity / remediation. |
| `.comment(finding_id, author, body, internal=True) -> dict` / `.comments(finding_id) -> list[dict]` | Comments. |
| `.timeline(finding_id) -> list[dict]` / `.board(status=None) -> dict` | Timeline / kanban. |
| `.find_duplicates() -> list[list[int]]` / `.compare(a, b) -> dict` | Dedup / diff. |
| `.get(finding_id) -> dict` | Read one. |
| `WorkflowError` | Invalid transition. |

## `resources.py` — Resource control
| Symbol | Behavior |
|--------|----------|
| `ResourceMonitor()` / `.sample() -> dict` / `.within_limits(max_cpu_percent=100.0, max_memory_mb=None) -> bool` | CPU/memory sampling. |
| `AdaptiveConcurrency(initial=50, minimum=5, maximum=500, failure_threshold=0.2, step=5)` / `.record(success)` / `.value() -> int` | Dynamic concurrency. |

## `sanitize.py` — Sanitization
| Symbol | Behavior |
|--------|----------|
| `sanitize_text(value, max_length=2000) -> str` | Strip control chars, cap. |
| `sanitize_filename(name) -> str` | Safe filename. |
| `sanitize_html(value) -> str` | HTML-escape. |
| `redact_secrets(text) -> str` | Mask tokens/secrets. |
| `safe_host(host) -> str` | Normalize hostname. |

## `main.py` — Orchestration & CLI
| Symbol | Behavior |
|--------|----------|
| `read_targets(target) -> list[str]` | Read roots from file/arg. |
| `scan_root(root, cfg_dict, scope, fpdb, audit, report, metrics, resume, notifier) -> list[dict]` | Full scan pipeline. |
| CLI commands | `scan`, `config` (show/validate/export/profile/backup), `db` (stats/health/backup/restore/purge), `report`, `serve`, `worker`, `platform`, `health`, `interactive`, `network`, `email` |

---

# Phase 7 — Enterprise Maturity

## New modules
| Module | Symbols |
|--------|---------|
| `workers.py` | `WorkerRegistry` (register/heartbeat/status/load_balance), `ScanLock` (acquire/release), `ScanCoordinator` (start/finish/request_cancel/is_cancelled) |
| `secrets.py` | `SecretManager` (set/get/list_keys), `generate_key`, `derive_key`, `encrypt_file`, `decrypt_file` |
| `fpstats.py` | `FingerprintStats` (stats/quality/change/rollback/history) |
| `reporting.py` | `ReportPlatform` (schedule/schedules/branding/approve/sign/verify_signature/encrypt) |
| `trends.py` | `TrendAnalyzer` (set_baseline/compare_baseline/record/trend/record_health/health/sla) |
| `tenancy.py` | `TenantManager` (create/check_quota/record_usage/export/import/audit_report) |
| `assetext.py` | `AssetIntelligence` (set_lifecycle/record_seen/verify_ownership/add_compliance/search/analytics) |
| `aituning.py` | `AITuner` (configure/set_prompt/render_prompt/confidence/validate_output/summarize/usage/audit_log) |
| `ops.py` | `OpsCenter` (health/set_flag/flag/set_maintenance/is_maintenance/register_task/start_task/stop_task/task_status/announce/announcements/apply_upgrade/current_version/diagnostics_bundle), `BackgroundTask` |
| `cliutil.py` | `CLIError`, `JSONOutput`, `CLIHistory`, `theme`, `diagnostics` |
| `perf.py` | `TTLCache`, `benchmark`, `profile_cpu`, `profile_memory`, `stress_test`, `scaling_probe` |
| `sbom.py` | `SBOM` (generate/audit/supply_chain_checks) |

## Extended modules
| Module | Additions |
|--------|-----------|
| `db.py` | 9 entities (WorkerNode, LoginHistory, ApiKeyMeta, EvidenceAttachment, ReportMeta, Tenant, TenantUsage, FingerprintHistory, AlertRule); `SCHEMA_VERSION="3"`; Finding +due_at/sla_state/escalated/risk_accepted/approved_by/fp_confirmed; User.tenant_id; Alert +group/owner/dedup_key; worker/login/apikey/evidence/report/tenant/usage/fp/alert-rule facade methods |
| `auth.py` | API-key expiry+revocation, `create_api_key`/`rotate_api_key`/`key_scopes`, login ip/ua + history, `login_history`, `security_events`, `detect_anomaly`, `max_sessions`, `revoke_all_sessions`; JWT `jti` for uniqueness |
| `findings.py` | `set_due`/`refresh_sla`/`escalate`/`confirm_false_positive`/`accept_risk`/`approve`/`verify_remediation`/`attach_evidence`/`evidence`/`apply_template` |
| `alerts.py` | Rules, suppression, dedup, grouping, owner, escalation, `analytics` |
| `api.py` | Request/WebSocket, `_trace` middleware + X-Request-ID, `/api/analytics`, `/ws/live` |
| `web.py` | Light/dark themes, widget grid, risk heatmap, attack-surface SVG graph, saved searches |

## Deploy & docs
`deploy/kubernetes.yaml`, `deploy/helm/{Chart.yaml,values.yaml,templates/deployment.yaml}`,
`docs/{ARCHITECTURE.md,THREAT_MODEL.md,ADMIN_HANDBOOK.md,UPGRADE.md,DR.md}`.

## Tests
`tests/test_phase7.py` — 16 tests; full suite **66 passed**.

---

# Phase 8 — Enterprise Integrations

## New modules
| Module | Symbols |
|--------|---------|
| `telemetry.py` | `Telemetry` (counter/gauge/histogram/span/metrics_text/uptime/info/error), `PrometheusRegistry` (self-contained text exposition), `OTelTracer` (OpenTelemetry when installed, OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` set, else no-op), `JsonFormatter`, `setup_logging` |
| `sso.py` | `SSO` (register_oidc/register_saml/map_claims/login_oidc/login_saml), `OIDCProvider` (discovery/authorize_url/exchange_code/verify_id_token via JWKS), `SAMLProvider` (parse_response, optional signxml verification), `SCIMClient` (provision/deprovision), `WebAuthnManager` (fido2-backed, reports unavailable otherwise) |
| `tasks.py` | `TaskQueue` (enqueue/claim/complete/fail/stats; DB or Redis backend), `Scheduler` (cron add/due/tick), `TaskWorker` (register/run_once/run_forever), `parse_cron`/`cron_matches`/`next_cron_run`, `retry_delay` |
| `intel.py` | `Intel` (enumerate/enrich/enabled_sources, DB TTL cache), sources `CrtSh`, `VirusTotal`, `Shodan`, `Censys`, `SecurityTrails` (opt-in; `available=False` when unconfigured) |

## Extended
| Area | Additions |
|------|-----------|
| `db.py` | `SCHEMA_VERSION="4"`; entities `Task`, `TaskRun`, `Schedule`, `SsoConfig`, `WebAuthnCredential`, `IntelCache`; facade: task enqueue/claim/complete/fail/status/stats, schedules, SSO config, WebAuthn credentials, intel cache |
| `auth.py` | `get_user`, `provision_user` (SSO identity → local user, policy-bypassing random password) |
| `api.py` | `create_app(..., telemetry, sso)`; `GET /metrics` (Prometheus), `GET /api/sso/providers` |
| `main.py` | CLI groups `tasks` (enqueue/worker/stats/schedule-add/schedule-list) and `intel` |
| `requirements.txt` | Optional extras commented: opentelemetry-sdk, prometheus-client, redis, fido2, signxml |

## Tests
`tests/test_phase8.py` — 11 tests; full suite **77 passed**.

---

# Phase 9 — Scan Depth

## DNS depth (`resolver.py`)
- `resolve_record` now also harvests **PTR, DNAME, SRV**, **SPF** (from TXT) and **DMARC** (`_dmarc.<host>` TXT), alongside existing A/AAAA/CNAME/MX/NS/TXT/SOA/CAA + DNSSEC AD flag + `dangling`.
- `zone_transfer(root)` — best-effort AXFR/IXFR against NS (threaded, refusals ignored).
- `nsec_walk(root, max_names)` — best-effort NSEC walk.
- `consensus(host)` — multi-resolver view (wraps `check_propagation`).
- `_query` now decodes target-valued records (CNAME/PTR/DNAME/NS/SRV).

## TLS SAN feedback (`tls.py` + `main.py`)
- `cert_hosts(host)` returns SANs + CN from the peer certificate.
- Scan promotes in-scope SANs into a second resolve+verify pass (`enable_san_promotion`, default on).

## Deep HTTP verification (`verifier.py`)
- Multiple paths (`verify_paths`, default `["/"]`), **HTTP→HTTPS fallback** (`verify_http_fallback`), body cap (`verify_max_body`).
- Adds `content_hash` (SHA-256 of body) and `redirect_chain` to every result.
- `Verifier(..., transport=...)` for offline tests.

## Fingerprint expansion (`config.yaml`, `fingerprints.py`)
- +16 real services (Heroku, Netlify, Vercel, Webflow, Pantheon, Acquia, Zendesk, Freshdesk, Helpjuice, Tilda, Unbounce, Fastly, Shopify, Azure Web Apps, Readme, …) → **53 total**.
- `FingerprintDB.merge()` and `.reload(path)` for hot-reload/override by service.

## Config
`enable_dns_deep` (default false), `enable_san_promotion` (true), `verify_paths`, `verify_http_fallback`, `verify_max_body`.

## Tests
`tests/test_phase9.py` — 7 tests; full suite **84 passed**.

# Phase 11 — Production validation & hardening

## Proof engine (`proof.py`)
- Multi-signal scoring (fingerprint + status + confidence + stability + FP signals + HTTP) → `proof_level` = **confirmed / probable / manual / none** with 0–100 score and reasons.
- Attached to every result as `proof`; CSV now has `proof_level`, `proof_score`, `validated`.

## Validation & safe PoC (`validate.py`)
- `Validator` re-verifies candidates N times (`validation_repeats`, default 2) → stability.
- `ContentHistory` per-host snapshots with SHA-256 **content diff over time**.
- `safe_poc()` emits a **non-destructive** canary-TXT proof (no exploitation); bundles written to `reports/validation/<host>.json`.
- New CLI: `python -m scanner.main validate --report reports/scan_*.json [--repeats N]`.

## Evidence store (`evidence.py`) — spec 14
- Centralized, tamper-evident store for requests, responses, screenshots, logs, payloads, and proof files.
- Every artifact is **SHA-256 hashed**, optionally **encrypted at rest** (Fernet, when `SCANNER_ENCRYPTION_KEY` is set), and appended to a **hash chain** (`evidence_chain`: `prev_hash` → `hash`) for tamper detection.
- `EvidenceStore.add()` normalizes kind/MIME, enforces `evidence.max_bytes`, links to findings (`evidence_links`), and writes an audit event; `verify()` recomputes hashes and walks the chain; `export()` writes a `manifest.json` plus raw and **redacted** text copies (secrets/tokens/cookies masked).
- Tables: `evidence`, `evidence_links`, `evidence_chain` (schema v24). CLI: `evidence add|show|verify-chain|export` (alongside spec-13 `attach|list|verify`). API: `GET/POST /api/evidence`.
- Config (`config.yaml` → `evidence`): `max_bytes` (100 MiB), `encrypt` (true), `dir` (`reports/evidence`).

## Bugcrowd report generation (`bugcrowd.py`) — spec 15
- Renders submission-ready per-finding reports (title, summary, affected asset, description, steps to reproduce, PoC, evidence, impact, severity reasoning, remediation, VRT category) from a finding + linked evidence.
- Templates: built-in `bugcrowd` (md/html/json) plus DB-stored custom Jinja templates (`report_templates`); HTML autoescapes, JSON emits structured context.
- VRT category resolved from CWE/class; severity reasoning derived from CVSS; PoC and text redacted before render (reuses spec-14 redaction).
- Output hashed (SHA-256) and attached as `finding_reports` rows; reproducible from finding + evidence. Tables: `report_templates`, `finding_reports` (schema v25).
- CLI: `report generate --finding --format`, `report template list|add`. API: `GET/POST /api/reports`.
- Config (`config.yaml` → `report`): `default_format` (md), `include_evidence` (true), `include_vrt` (true), `dir` (`reports/findings`), `template` (`bugcrowd`).

## Technology intelligence engine (`tech_engine.py`) — spec 16
- Passive signature detection across HTTP headers, body, JavaScript, and TLS certificate fields; maps frameworks, CMS, servers, JS libraries, cloud platforms, CDNs, and databases.
- Each hit carries version (when extractable), confidence, risk, testing recommendation, and the matched evidence snippet + source; local signature DB only (no external API, no active probing).
- `strict_version` drops hits without a version; `min_confidence` filters low-confidence matches; DB-stored `tech_rules` extend the built-in rules.
- Persists `technologies` and links to assets via `tech_assets`. Tables: `technologies`, `tech_assets`, `tech_rules` (schema v26).
- CLI: `tech detect --program`, `tech list`. API: `GET /api/tech`.
- Config (`config.yaml` → `tech`): `strict_version` (false), `min_confidence` (30).

## Research knowledge base (`kb.py`) — spec 17
- Personal security knowledge system: payloads, patterns, notes, observations, methods, and lessons with CRUD, tagging, full-text search, and finding/asset links.
- Bodies encrypted at rest with Fernet when `SCANNER_ENCRYPTION_KEY` is set and `kb.encrypt` is true; search runs over decrypted bodies (in-memory index, substring + token overlap).
- Links to findings/assets (`kb_links`) and evidence attachments (`kb_attachments`); export/import as JSON bundles.
- Tables: `kb_entries`, `kb_links`, `kb_attachments` (schema v27). CLI: `kb add|list|show|search|link|export`. API: `GET/POST /api/kb`.
- Config (`config.yaml` → `kb`): `encrypt` (true), `dir` (`reports/kb`).

## Automation workflow engine (`automation.py`) — spec 18
- Unattended research pipelines: a workflow is a DAG of typed steps (recon, assets, crawl, http, js, api, vuln, validate, report) executed in topological order.
- DAG validation (unknown/duplicate steps, cycle detection, dependency ordering); each step is a fixed idempotent handler over persisted data (no arbitrary code execution), records status/attempts/output, retries up to `workflow.retry`, and resumes by skipping steps already done in a prior run.
- The `report` step regenerates Bugcrowd artifacts, so a workflow produces the same artifacts as manual steps. Runs emit a manifest of step outputs.
- Tables: `auto_workflows`, `auto_workflow_runs`, `auto_workflow_steps`, `auto_schedules` (schema v28). CLI: `workflow create|run|list|logs|schedule add`. API: `GET/POST /api/automation`.
- Config (`config.yaml` → `workflow`): `max_parallel`, `retry` (2).

## Platform dashboard (`dashboard.py`) — spec 19
- Read-only projection over existing data (no new tables): twelve pages — overview, programs, assets, recon, endpoints, technologies, apis, findings, evidence, reports, kb, settings — each with search/filter/pagination and detail links.
- Explainable program risk score = weighted sum of finding severity, asset criticality, and exposure, capped 0–100 with a level; every factor and its points are returned so a researcher can see why a program ranks where it does.
- Role-aware: pages declare a required permission (`scan:read`/`report:read`/`config:write`); `index(role)` marks allowed pages and `page()` raises `PermissionError` otherwise. Settings is admin-only and never renders secrets.
- CLI: `dashboard pages|show|risk`. API: `GET /api/dashboard?program_id&page&q&limit&offset`. Config (`config.yaml` → `dashboard`): `page_size`, `severity_weight`, `criticality_weight`, `exposure_weight`.

## Reporting & analytics (`analytics.py`) — spec 20
- Reproducible time-series analytics over raw tables: `aggregate()` recomputes and upserts one day's `analytics_daily`/`analytics_tech`/`analytics_severity` rows (idempotent on date+program); any stored row can be recomputed from source data.
- Metrics: assets by type, findings by severity/class, confirmation rate, mean time to confirm, tech adoption, and program risk trend (reuses the spec-19 explainable risk score).
- `trend()` returns a per-metric series; `export()` emits CSV or JSON of daily+tech+severity. No ML, no external BI, no PII.
- Tables: `analytics_daily`, `analytics_tech`, `analytics_severity` (schema v29). CLI: `analytics summary|trend|export`. API: `GET /api/analytics?program_id&aggregate&metric&format&start&end`.

## Security & quality controls (`quality.py`) — spec 21
- Cross-cutting controls self-audit: `SecurityQualityAudit.run()` verifies the binding matrix (auth/RBAC, crypto at rest, audit log, fail-closed scope, rate limiter, Pydantic input validation, sanitized errors, retention, SBOM) and returns pass/fail per control with an overall verdict.
- Data retention with legal hold: `RetentionEngine.purge(days)` deletes scans/crawl data older than `retention_days` but skips any program under legal hold; `--no-hold` overrides. Holds are first-class rows (`legal_holds`) managed via CLI/API.
- Table: `legal_holds` (schema v30). CLI: `quality audit|retention|hold add|list|remove`. API: `GET /api/quality`, `POST /api/quality/hold`.

## Attack Surface Intelligence Engine (`attack_surface.py`) — spec 22
- Additive facade over the existing collection/normalization/scoring/relationship/change primitives (`platform/intelligence.py`, `core/db.py`); preserves all discovery, scanning, reporting, and CLI behavior.
- `picture()` returns the complete, source-attributed picture for an authorized target — records, assets, DNS, certs, technologies, relations, timeline, scores, graph, and change diff — without external SaaS; unavailable sources contribute no records (never fabricated).
- `normalize()` canonicalizes asset value/type (lowercase, strip trailing dot; URL preserved) and `dedupe()` collapses by `(kind, asset, value, source)` for idempotent collection.
- CLI: `intelligence picture`. API: `GET /api/intelligence/records|assets/{value}|graph|changes|scores|picture` (framework router + FastAPI).

## Authorization / legal gate (`authorization.py`)
- Fail-closed `Authorization` (program, roots, actions, expiry, max_depth) + `enforce()`.
- `require_authorization: true` (default) refuses any root not in `authorization.roots` unless `--authorize` is passed.
- `config.yaml` ships an `authorization` block (edit to your program).

## Scale & robustness
- Phase 10 hardening now **default-on**: rate limit (global 20/s, per-host 5/s), circuit breaker, accuracy baseline, bulk persist, SQLite WAL.
- `egress_guard: true` blocks private/loopback targets (SSRF) by default.
- Sharding: `--shard-index/--shard-count`; `distributed.Coordinator` (deterministic sharding + optional Redis worker registry, heartbeats, rebalance).

## Auth hardening
- API is fail-closed: `require_api_key: true`; RBAC roles admin/operator/viewer + custom DB roles; security headers (nosniff, DENY, CSP, HSTS, Permissions-Policy, COOP/CORP, X-Request-ID).

## Tests
`tests/test_phase11.py` — 10 tests; full suite **100 passed**.

# Phase 12 — Should-have hardening

## Fingerprints & playbooks
- Expanded to **65 services** (GitHub Pages, Ghost, Tumblr, WordPress, Bitbucket,
  Intercom, Help Scout, Cargocollective, Statuspage, Unbounce, Kinsta, Better
  Uptime, Acquia, Zendesk, …).
- `platform/playbooks.py`: per-provider claim steps; surfaced by `claim init`.

## SSO integration tests
- `tests/test_phase12.py`: OIDC login against a fake IdP (RSA JWKS + JWT),
  SAML unsigned assertion parsing, WebAuthn graceful degradation.

## API hardening
- `deploy/nginx/tls.conf`: TLS termination, HSTS, rate limit, `/metrics` CIDR.
- `docs/RUNBOOK_SECRETS.md`: rotation for JWT/DB/SSO/API keys.
- `docs/RATE_LIMITS.md`: tuning guidance per profile.

## Observability
- `deploy/observability/grafana-dashboard.json` + `alerts.yml`.
- Emits `proof_confirmed_total`; existing `subdomains_discovered`,
  `scan_duration_seconds`, `http_429_total`.

## Tests
`tests/test_phase12.py` — 4 tests; full suite **105 passed**.

## Production must-haves
- **Per-engagement config** — `engagement init --client --roots --program` writes a scoped config (authorization gate on).
- **Retention + encryption at rest** — `settings.retention_days` auto-purges old scans; `core/crypto_store.py` (Fernet, key from `SCANNER_ENCRYPTION_KEY`, passphrase derivation); `db encrypt/decrypt`.
- **Packaging/CI** — `pyproject.toml` (`takeover-scanner` console script, extras), `requirements.lock`, `.github/workflows/ci.yml` (py3.12/3.13, pytest, config validate, distributed smoke, docker build), `deploy/docker-compose.ci.yml` (postgres+redis healthchecks).
- **Automated registration** — `platform/register.py` (S3 via boto3, GitHub Pages via API; credential-gated, manual fallback); `claim register`; `auto_register`.
- **E2E/failure injection** — `scripts/e2e_check.py` (Redis-down shard fallback, 429 storm, claim round-trip).

## Tests
`tests/test_phase13.py` — 4 tests; full suite **111 passed**.
## Attack Surface Intelligence (modules 01 + 22)
- Program workspaces with scope rules (deny precedence, CIDR/IP, wildcard, API), notes, members, history.
- Intelligence records with source/confidence, DNS/cert/tech/relation/timeline tables, explainable scoring, graph and change report.
- CLI: `program`, `intelligence`; API: `/api/programs`, `/api/intelligence/*`.
- Schema v7; full suite **121 passed**.
## Advanced Parameter Intelligence (Phase 1)
- Aggregates parameters from crawler params, endpoint query/body, JS-extracted params, and crawl URLs into a dedicated `parameter_intel` table (schema v31).
- Rule-based classification (`auth`, `authz`, `file_path`, `redirect`, `upload`, `sensitive` -> high; `user_id`, `object_id`, `debug`, `search` -> medium; else low) with datatype inference and category labels.
- `ParameterIntelligenceEngine.for_program(db, pid, cfg)` with `collect()`, `generate_findings()` (EvidenceStore + dedup by class/subdomain), `run()`, `summary()`, `export()`.
- CLI: `parameters collect|list|dangerous|stats|export`; API: `GET /api/parameters`, `GET /api/parameters/stats`, `POST /api/parameters/collect`.
- Workflow module `parameters` (recon dependency); dashboard page `parameters`; `Report.save_parameter_report`.
- Schema v31; full suite **381 passed**.
## Animated Terminal Activity
- Module-specific ASCII mascot animations (recon/crawler/dns/security/report/worker) with smooth frame animation and live stats: current module, elapsed, items, discoveries, findings, errors.
- Auto start/stop across workflows, workers, crawler, intelligence collection, and reports; plain no-ANSI fallback for CI/non-TTY (`ENUMERATOR_ACTIVITY=0|1`).
- `scanner/cli/activity.py`; `tests/test_activity.py` (7 tests).

## Analysis modules in workflow + dashboard (specs 02/05/06/07/08/09/10/11/12)

Batch-safe analysis steps now run in the workflow pipeline and appear on the
dashboard. All are offline and operate on already-collected data (no active
testing, no `--authorize` needed):

- `api` — discover API endpoints from crawl/JS evidence (`ApiTestingEngine.discover`).
- `access` — rebuild the role/endpoint permission matrix (`AccessTestingEngine`).
- `http` — analyze HTTP observations for the latest crawl job (`HttpAnalysisEngine`).
- `js` — analyze collected JavaScript for the latest crawl job (`JsAnalyzer`).

New dashboard pages: `http`, `js`, `access`, `auth`, `vuln`, `browser`,
`validate`. New presets: `api-app`; `full` now includes the analysis modules.

CLI dispatch fix: `tech`, `kb`, `dashboard`, `analytics`, `quality` are now in
the `__main__` known-command set (previously registered but not dispatched).

Tests: `tests/test_spec_wiring.py` (modules, deps, pages, CLI registration,
offline-safe runners). `scanner/workflow/workflows.py`,
`scanner/reporting/dashboard.py`, `scanner/cli/catalog.py`, `scanner/main.py`.


## Spec 23 � Authorization Testing and IDOR/BOLA Analysis (complete)

Real authorization testing built on the existing `AccessTestingEngine`:
IDOR/BOLA/horizontal/vertical differential testing with object-ownership
validation and candidate?finding promotion.

- Ownership: `_owner_id` extracts the object owner from JSON responses;
  `_ownership` flags when a requester accesses an object owned by another
  identity.
- Promotion: `AccessTestingEngine.promote_candidates(kind)` turns candidate
  access tests into professional findings with an `access-test` evidence
  record; `Database.mark_access_test_promoted` makes it idempotent.
- CLI: `access promote --program <id> [--kind idor|bola|horizontal|vertical]`.
- Tests: `tests/test_access_control.py` (ownership violation, promotion
  idempotency). Spec: `docs/SPEC-23.md`. Roadmap: `docs/SPEC-ROADMAP.md`.
