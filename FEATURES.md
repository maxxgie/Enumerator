# Subdomain Takeover Scanner — Complete Feature Documentation

> A production-grade, async, enterprise-capable Subdomain Takeover detection platform.
> This document describes **every** feature in the codebase, large and small, module by
> module, with the exact file and line references so you can navigate the source.

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [Architecture & Module Map](#2-architecture--module-map)
3. [CLI (Command Line Interface)](#3-cli-command-line-interface)
4. [Configuration System](#4-configuration-system)
5. [Scope Enforcement (Legal Safety)](#5-scope-enforcement-legal-safety)
6. [Scanning Engine & Task Queue](#6-scanning-engine--task-queue)
7. [Subdomain Discovery Engine](#7-subdomain-discovery-engine)
8. [DNS / Resolution Engine](#8-dns--resolution-engine)
9. [Fingerprint Engine](#9-fingerprint-engine)
10. [HTTP Verification Engine](#10-http-verification-engine)
11. [TLS Analysis Engine](#11-tls-analysis-engine)
12. [Takeover Verification & False-Positive Reduction](#12-takeover-verification--false-positive-reduction)
13. [Risk Scoring Engine](#13-risk-scoring-engine)
14. [Screenshot Evidence](#14-screenshot-evidence)
15. [Reporting Engine](#15-reporting-engine)
16. [Asset Inventory](#16-asset-inventory)
17. [Monitoring & Change Detection](#17-monitoring--change-detection)
18. [Notifications](#18-notifications)
19. [Metrics / Prometheus Exporter](#19-metrics--prometheus-exporter)
20. [Plugin System](#20-plugin-system)
21. [Database System](#21-database-system)
22. [Authentication, Authorization & Security](#22-authentication-authorization--security)
23. [Multi-Tenancy (Orgs/Teams/Projects)](#23-multi-tenancy-orgsteams--projects)
24. [REST API](#24-rest-api)
25. [Web Dashboard](#25-web-dashboard)
26. [AI Intelligence](#26-ai-intelligence)
27. [Third-Party Integrations](#27-third-party-integrations)
28. [Distributed Worker & Job Queue](#28-distributed-worker--job-queue)
29. [Resumable State & Checkpointing](#29-resumable-state--checkpointing)
30. [Audit Logging](#30-audit-logging)
31. [Testing](#31-testing)
32. [Deployment](#32-deployment)
33. [Dependencies](#33-dependencies)
34. [End-to-End Scan Lifecycle](#34-end-to-end-scan-lifecycle)
35. [Quick Reference Tables](#35-quick-reference-tables)

---

## 1. System Overview

The platform discovers subdomains for an in-scope root domain, resolves their DNS
infrastructure, fingerprints the services they point to (CNAME targets), verifies whether
a dangling resource can be taken over, scores the risk, and emits reports, dashboards,
API data, and alerts. It is fully asynchronous, resumable, multi-tenant, and ships with a
REST API, a web dashboard, a distributed worker, and a CLI.

**Design principles enforced in code**

- **Legal safety first** — a hard scope gate refuses to touch any out-of-scope host
  (`scope.py`), and the default config only allows `example.com`.
- **Accuracy over volume** — multi-signal fingerprinting, wildcard detection, CDN/parking
  detection, and confidence scoring reduce false positives (`verifier.py`, `fingerprints.py`).
- **Production dependencies** — `httpx`, `dnspython`, `SQLAlchemy 2.0`, `FastAPI`,
  `passlib`/`bcrypt`, `PyJWT`, `cryptography`, `reportlab`, `Playwright`, `pydantic`,
  `Jinja2`, `click`, `rich`.
- **No placeholders** — every module is fully implemented; the only `mock` in the repo is a
  real mock HTTP server used by tests (`tests/mock_server.py`).

---

## 2. Architecture & Module Map

```
Enumerator/
├─ scanner/
│  ├─ main.py          # CLI entrypoint (click) + scan orchestration
│  ├─ config.py        # pydantic config model + validation
│  ├─ config.yaml      # settings + scope + 30 fingerprint signatures
│  ├─ scope.py         # in-scope enforcement (hard fail)
│  ├─ queue.py         # async task queue: pause/resume/cancel/retry + speed presets
│  ├─ state.py         # resumable JSON checkpoints (atomic writes)
│  ├─ discovery.py     # passive OSINT + active brute + permutation/mutation
│  ├─ resolver.py      # async DNS: A/AAAA/CNAME/MX/NS/TXT/SOA/CAA, DNSSEC, wildcard,
│  │                   #   propagation, history, caching, retry budget
│  ├─ fingerprints.py  # fingerprint DB + multi-signal + chain-aware matching
│  ├─ verifier.py      # async HTTP verification + FP reduction + TLS/screenshot hooks
│  ├─ tls.py           # certificate parsing, SAN, expiry, mismatch, weak-TLS
│  ├─ screenshots.py   # Playwright headless-Chromium evidence capture
│  ├─ risk.py          # severity/impact/exploitability/priority scoring
│  ├─ report.py        # JSON/CSV/Markdown/HTML/XML/SARIF + PDF
│  ├─ assets.py        # file-backed asset inventory + history
│  ├─ monitor.py       # continuous monitoring / diff / change detection
│  ├─ notify.py        # Slack/Discord/webhook/email notifications
│  ├─ metrics.py       # Prometheus text metrics + live /metrics exporter
│  ├─ plugins.py       # custom fingerprint + entry-point plugin loading
│  ├─ audit.py         # JSONL audit log + tail()
│  ├─ db.py            # SQLAlchemy 2.0 ORM: 13 entities + Database facade + indexes
│  ├─ auth.py          # passlib bcrypt + PyJWT + API keys + RBAC
│  ├─ orgs.py          # multi-tenancy: orgs/teams/projects/memberships
│  ├─ api.py           # FastAPI app + framework-agnostic API router + rate limiter
│  ├─ web.py           # Chart.js dashboard renderer
│  ├─ ai.py            # OpenAI-compatible client + heuristic fallback
│  ├─ integrations.py  # GitHub/Jira/Slack/Splunk/SIEM real HTTP integrations
│  └─ worker.py        # distributed job worker (claims DB queue)
├─ tests/              # phase1–phase4 suites + fixtures + mock_server.py
├─ requirements.txt    # full professional dependency stack
├─ Dockerfile          # container build
└─ *.md                # specs + this document
```

---

## 3. CLI (Command Line Interface)

Defined in `scanner/main.py` with `click`. The `scan` command is the default.

| Flag | Type | Purpose |
|------|------|---------|
| `TARGET` (arg) | str or file | Root domain, or a path to a file of roots (one per line). |
| `--config` | path | Config file (default `scanner/config.yaml`). |
| `--passive` | flag | Force passive-only discovery (public logs, no brute force). |
| `--output` | path | Report output directory (overrides `report_dir`). |
| `--speed` | `fast\|normal\|deep` | Speed preset (concurrency/delay). |
| `--proxy` | URL | HTTP proxy for verification requests. |
| `--no-resume` | flag | Ignore checkpoint and start fresh. |
| `--metrics-port` | int | Serve live Prometheus metrics at `http://127.0.0.1:<port>/metrics`. |
| `--monitor` | flag | Enable continuous-monitoring diff. |
| `--notify` | flag | Enable notifications on confirmed vulns. |
| `--custom-fingerprints` | path | Extra fingerprint YAML. |
| `--db` | path | Platform DB path (default `scanner.db`). |
| `--dashboard` | path | Write HTML dashboard to this path. |
| `--serve` | int | Serve REST API on this port (docs at `/docs`). |

**`platform` sub-command** (`main.py:214`): `--db <path>` and `--backup <path>` to back up
the SQLite database and exit.

Output uses `rich` for colored console logging. After a scan it prints report paths, DB
persistence confirmation, and a summary line.

---

## 4. Configuration System

`scanner/config.py` defines a strict `pydantic` model validated at startup; invalid config
fails fast with an aggregated error list before any network use (`load_config`,
`config.py:81`).

**`Settings`** (`config.py:15`) — every option with its default and bounds:

| Option | Default | Notes |
|--------|---------|-------|
| `concurrency` | 50 | 1–10000 |
| `per_request_delay` | 0.0 | seconds between HTTP requests |
| `http_timeout` | 10.0 | >0 |
| `dns_timeout` | 5.0 | >0 |
| `dns_retries` | 2 | ≥0 |
| `retry_backoff_base` | 0.5 | exponential backoff base |
| `max_retry_after` | 120.0 | cap on honored `Retry-After` |
| `resume` | true | checkpoint/resume |
| `passive_only` | false | no active brute force |
| `verify_ssl` | true | TLS verification for HTTP |
| `user_agent` | scanner/0.2 | HTTP UA |
| `wordlist_file` | null | brute-force wordlist |
| `report_dir` | reports | output dir |
| `audit_log` | reports/audit.jsonl | audit log path |
| `speed` | normal | fast/normal/deep |
| `proxy` | null | HTTP proxy |
| `checkpoint_every` | 25 | hosts between checkpoints |
| `max_retries_per_host` | 3 | per-host retry budget |
| `enable_tls` | true | TLS analysis |
| `enable_risk` | true | risk scoring |
| `enable_assets` | true | asset inventory |
| `enable_monitor` | false | monitoring diff |
| `enable_notify` | false | notifications |
| `recursive` | false | recursive discovery |
| `enable_screenshots` | false | Playwright screenshots |
| `notify` | {} | notification channel config |

**`ScopeConfig`** — `allow` / `exclude` host lists.
**`Fingerprint`** — service signature schema (see §9).
**`Config`** — bundles `settings`, `scope`, `fingerprints`.

`config.yaml` ships 30 ready signatures across Cloud, Hosting, and SaaS providers
(§9), plus the `notify` block (Slack/Discord/SMTP/webhook).

---

## 5. Scope Enforcement (Legal Safety)

`scanner/scope.py`. `Scope.from_config` normalizes allow/exclude. `is_in_scope` returns
true only if a host matches an `allow` entry and no `exclude` entry (suffix-aware,
`scope.py:24`). `enforce` raises `ScopeError` for any out-of-scope host
(`scope.py:39`). **An empty `allow` list means nothing is in scope** — the scanner refuses
to run until you add a real root. This is the primary legal guardrail for bug-bounty use.

---

## 6. Scanning Engine & Task Queue

**Queue** (`scanner/queue.py`):
- `ScanQueue` with `QueueControl` (paused/cancelled flags).
- `run(worker, concurrency)` — async, semaphore-bounded, honors pause/cancel at three
  checkpoints, collects failures (`queue.py:39`).
- `retry_failed()` — returns and clears failed hosts for a second pass (`queue.py:66`).
- `SPEED_PRESETS` — fast (200 conc, 0 delay), normal (50, 0), deep (10, 0.5s)
  (`queue.py:8`); `apply_speed` overlays a preset onto settings (`queue.py:72`).

**Orchestration** (`main.py:scan_root`, line 41):
1. `scope.enforce(root)` — legal gate.
2. Wildcard DNS detection (`resolver.detect_wildcard`).
3. Resume from checkpoint if enabled.
4. Discovery (`discover`).
5. Async resolve with semaphore + retry pass.
6. Verification (`Verifier.run`).
7. Risk enrichment (`risk.enrich`).
8. Checkpoint + asset inventory + optional monitor/notify.
9. Return results; `main` persists to DB and writes reports.

Retries, timeouts, rate honoring (`Retry-After`), proxy, IPv4/IPv6 (AAAA), and concurrency
are all handled across `queue.py`, `resolver.py`, and `verifier.py`.

---

## 7. Subdomain Discovery Engine

`scanner/discovery.py`. Merges passive + active sources, normalizes, deduplicates.

**Passive (OSINT) sources** (run concurrently via `asyncio.gather`, `discovery.py:184`):
- **crt.sh** Certificate Transparency (`passive_crtsh`, line 33).
- **Anubis / jldc.me** passive DNS (line 69).
- **RapidDNS** (line 86).
- **BufferOver** (line 102).
- **Wayback Machine** CDX URLs (line 119).

**Active**:
- **DNS brute force** with a built-in 60-word default list or a custom `wordlist_file`
  (`active_bruteforce`, line 53; `_load_wordlist`, line 23).
- **Permutation engine** — dev/stage/test/qa/uat/beta/demo prefixes and -staging/-dev/
  -test/-qa/-prod/-internal suffixes (`permutations`, line 137).
- **Mutation engine** — character/number variation (`mutate`, line 154).
- **Environment discovery** — dev/staging/prod/old/backup class names
  (`environment_discovery`, line 174).
- **Recursive discovery** hook (`recursive_discovery`, line 179) gated by `recursive`.

All results are filtered to end with the root and audited (`discover_done`). Each source
failure is caught and audited without aborting the scan.

---

## 8. DNS / Resolution Engine

`scanner/resolver.py` using `dnspython` async resolver.

- **Record types**: A, AAAA, CNAME, MX, NS, TXT, SOA, CAA (`resolve_record`, line 119).
- **CNAME chain following** up to 10 hops with loop protection (`cname_chain`, line 103).
- **Dangling detection**: chain present but no A/AAAA (`resolver.py:134`).
- **Wildcard detection** via random 12-char probe (`detect_wildcard`, line 91).
- **DNSSEC detection** via AD flag (`_dnssec`, line 137).
- **DNS propagation check** across 8.8.8.8 / 1.1.1.1 / 9.9.9.9 (`check_propagation`,
  line 75).
- **DNS history** per host JSON under `reports/dns_history/` (`load_history`/
  `save_history`, lines 57–73).
- **Caching** of every (host, rdtype) query (`_cache`, line 29).
- **Retry budget** with exponential backoff; NXDOMAIN/NoAnswer cached as empty
  (`_query`, line 34).
- **Failure tracking** (`self.failures`) for the retry pass.

---

## 9. Fingerprint Engine

`scanner/fingerprints.py` + 30 signatures in `config.yaml`.

**Signature fields** (`Fingerprint` dataclass): `service`, `cname_pattern`,
`fingerprint` (body substring), `http_status`, `confidence` (high/medium/low),
`body_hash` (SHA-256), `header_contains`, `redirect_chain`.

**Matching**:
- `cname_matches` supports wildcard `*.` patterns (`fingerprints.py:23`).
- `match_cname` / `match_chain` — chain-aware, matches any hop (lines 60–74).
- `verify_signature` — AND of body / status / body-hash / header / redirect signals
  (line 76).
- `classify` — high-confidence + non-wildcard ⇒ `vulnerable`; else
  `needs_manual_verification`; signature miss ⇒ `not_vulnerable` (line 92).
- `test_signature`, `add`, `to_template` helpers.

**Bundled providers**: AWS S3, AWS CloudFront, Azure App Service, Azure Blob Storage,
Google Cloud Storage, GitHub Pages, GitLab Pages, Heroku, Netlify, Vercel, Firebase
Hosting, Fastly, Pantheon, Shopify, Zendesk, Salesforce, HelpScout, Statuspage, Intercom,
Ghost, Tumblr, WordPress, Bitbucket, Surge.sh, Readthedocs, Webflow, Kinsta, Cargo,
Uptimerobot.

---

## 10. HTTP Verification Engine

`scanner/verifier.py` using `httpx.AsyncClient` (connection pooling, limits, proxy, TLS
verify toggle, follow redirects).

- `_fetch` — 3 attempts, honors `Retry-After` on 429/503 capped at `max_retry_after`,
  records redirect chain (`verifier.py:37`).
- `check` — matches fingerprint against chain/final target, fetches `https://host/`,
  classifies, captures evidence (first 2000 bytes), computes FP signals, optional TLS +
  screenshot, updates metrics, audits (line 57).
- `run` — semaphore-bounded concurrent verification over all records (line 113).

---

## 11. TLS Analysis Engine

`scanner/tls.py` using `cryptography` + stdlib `ssl`.

`analyze(host)` (line 34) connects on 443 with `CERT_NONE` (to inspect even invalid certs)
and returns: issuer, subject, not_before/not_after, **expired**, **self_signed**,
**SAN** list, **mismatch** (host not in SAN and not a wildcard match), **weak_tls**
(SSLv2/3, TLSv1/1.1), and **tls_version**.

---

## 12. Takeover Verification & False-Positive Reduction

Multi-layered accuracy in `verifier.py` + `fingerprints.py`:
- **Multi-signal verification** (body + status + hash + header + redirect).
- **Wildcard filtering** — wildcard DNS downgrades high-confidence to manual review.
- **CDN detection** (`CDN_HINTS`: cloudflare/akamai/fastly/cloudfront/incapsula/sucuri).
- **Parking detection** (`PARKING_HINTS`: domain-for-sale, sedo, godaddy…).
- **Default-page detection** (`DEFAULT_PAGE_HINTS`: nginx/apache defaults).
- Any FP signal on a `vulnerable` result downgrades it to `needs_manual_verification`
  (`verifier.py:89`).

**Every finding carries**: subdomain, CNAME chain, final target, matched service,
confidence, status, HTTP status, evidence, FP signals, TLS data, screenshot (optional),
and risk block (severity/impact/exploitability/priority).

---

## 13. Risk Scoring Engine

`scanner/risk.py`. `score(result)` (line 12) computes:
- `confidence` score (high 90 / medium 60 / low 30).
- `impact` (80 for high-impact services like GitHub Pages, S3, Azure, GCP, Heroku,
  Netlify, Vercel, Firebase; else 50).
- `exploitability` (85 high-confidence, else 45).
- `priority` = weighted sum (0.4 conf + 0.35 impact + 0.25 exploitability).
- `severity` thresholds: ≥85 critical, ≥70 high, ≥50 medium, ≥30 low, else informational.
`enrich` attaches `risk` to every result.

---

## 14. Screenshot Evidence

`scanner/screenshots.py` using **Playwright** headless Chromium. `capture(host)` renders
`https://host/` and saves a full-page PNG under `reports/screenshots/`, returning the path
or `None` on failure/unavailability. Gated by `enable_screenshots` and only for
vulnerable/manual results (`verifier.py:95`).

---

## 15. Reporting Engine

`scanner/report.py` writes timestamped files (`save`, line 102) in **seven** formats:

| Format | Notes |
|--------|-------|
| **JSON** | roots + summary + full results |
| **CSV** | per-subdomain rows |
| **Markdown** | summary table + evidence blocks |
| **HTML** | styled summary + findings + evidence |
| **XML** | escaped finding elements |
| **SARIF 2.1.0** | GitHub/CI code-scanning format (`_sarif`, line 199) |
| **PDF** | reportlab, optional (`_maybe_pdf`, line 160) |

Summary block: total / candidates / confirmed / manual / elapsed. PDF renders a title,
summary line, and a findings table.

---

## 16. Asset Inventory

`scanner/assets.py`. File-backed `reports/assets.json` with per-domain subdomain records
(first_seen, last_seen, cname_chain, service, status, severity, provider), domain
tags/owner, and a history log. `record`, `tag`, `set_owner` methods. Gated by
`enable_assets`.

---

## 17. Monitoring & Change Detection

`scanner/monitor.py`. `diff(root, results)` (line 25) compares against a stored snapshot
and reports **added**, **removed**, **new_takeover_risk**, and **changed** hosts; appends a
JSONL timeline event and updates the snapshot. Gated by `enable_monitor` / `--monitor`;
prints new takeover risk to console.

---

## 18. Notifications

`scanner/notify.py`. `Notifier.notify(finding)` (line 22) dispatches to any configured
channel: **Slack** webhook, **Discord** webhook, generic **webhook**, and **email**
(SMTP with STARTTLS + login). Failures are audited, never fatal. Gated by
`enable_notify` / `--notify` and the `settings.notify` config block.

---

## 19. Metrics / Prometheus Exporter

`scanner/metrics.py`. `Metrics` tracks counters (subdomains_discovered, candidates_checked,
confirmed_total, manual_review_total, resolve_failures, http_429_total) and a
scan_duration gauge; `render()` emits Prometheus text format; `save()` writes `metrics.prom`.
`serve_metrics(metrics, port)` (line 41) starts a background threaded HTTP server exposing
live metrics at `/metrics` (Content-Type `text/plain; version=0.0.4`). Wired to
`--metrics-port` in `main.py` and shut down after the scan.

---

## 20. Plugin System

`scanner/plugins.py`. `load_fingerprint_plugins()` reads installed entry points in the
`subdomain_takeover_plugins` group; `load_custom_fingerprints(path)` loads extra YAML
signatures; `merge(base, extra)` combines DBs. Wired via `--custom-fingerprints`.

---

## 21. Database System

`scanner/db.py` — **SQLAlchemy 2.0 ORM**, 13 entities with relationships and indexes:

`Domain`, `Subdomain`, `Scan`, `Finding`, `Fingerprint`, `User`, `Report`,
`Notification`, `Org`, `Team`, `Project`, `Membership`, `Job`.

**Indexes** for scale: `subdomains(domain_id,host)` unique, status, severity;
`scans(domain_id)`; `findings(scan_id,status,severity,service)`; `users(api_key)`;
`jobs(status)`.

**`Database` facade** methods: `upsert_domain`, `record_scan`, `record_finding`,
`upsert_subdomain`, `add_user`, `user_by_key`, `stats`, `severity_distribution`,
`provider_distribution`, `list_domains`, `list_findings` (filter+paginate),
`get_finding`, `list_scans`, `list_subdomains`, `record_report`, `list_reports`,
`enqueue_job`, `claim_job`, `finish_job`, `backup` (SQLite online backup via copy),
`close`. A `_ConnShim` provides raw-SQL compatibility for legacy callers.

---

## 22. Authentication, Authorization & Security

`scanner/auth.py`:
- **Password hashing** — passlib bcrypt (`hash_password`/`verify_password`).
- **API keys** — `sk_` + 32-byte urlsafe token (`new_api_key`).
- **JWT sessions** — PyJWT HS256, 12h expiry (`login`/`decode_token`).
- **RBAC** — roles admin (`*`), operator (scan:run/read, report:read), viewer
  (scan:read, report:read); `has_permission`/`require` (auth.py:11,65).
- `Auth.create_user`, `authenticate_key`.

Security practices: secrets hashed, API keys random, JWT-signed, input validated by
pydantic (config + API bodies), RBAC enforced on API mutations, audit logging of sensitive
actions, scope gate against misuse.

---

## 23. Multi-Tenancy (Orgs/Teams/Projects)

`scanner/orgs.py` (ORM-backed): `create_org`, `create_team`, `create_project`,
`add_member`, `projects_for_org`. Entities `Org/Team/Project/Membership` in `db.py`.

---

## 24. REST API

`scanner/api.py` — FastAPI app (`create_app`, version 0.5) with auto OpenAPI docs at
`/docs`, plus a framework-agnostic `API` router for tests. Features: API-key auth,
RBAC permission dependencies, **fixed-window rate limiting** (`RateLimiter`, default
120 req/60s per key → 429), pagination + filtering, and audit access.

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | `/api/login` | none | Username/password → JWT |
| GET | `/api/stats` | key | Counts (domains/subdomains/scans/confirmed/users) |
| GET | `/api/severity` | key | Severity distribution |
| GET | `/api/providers` | key | Provider distribution |
| GET | `/api/domains` | key | Domains (paginated) |
| GET | `/api/assets` | key | Subdomains (filter by domain_id, paginated) |
| GET | `/api/findings` | key | Findings (filter severity/status/service, paginated) |
| GET | `/api/findings/{id}` | key | Single finding with evidence |
| GET | `/api/scans` | key | Scans (filter domain_id, paginated) |
| POST | `/api/scans` | `scan:run` | Enqueue a scan job → 202 + job_id |
| GET | `/api/reports` | key | Report records (paginated) |
| GET | `/api/audit` | `scan:read` | Recent audit events |
| POST | `/api/webhook` | key | Inbound webhook receiver |

`serve(app, host, port)` runs uvicorn. Wired to `--serve`.

---

## 25. Web Dashboard

`scanner/web.py` renders a self-contained HTML dashboard (Chart.js via CDN) with: stat
cards (domains/subdomains/scans/confirmed/users), a **severity doughnut**, a **provider
bar chart**, and a recent-findings table with severity coloring. `render(db)` builds it;
`save(db, path)` writes it. Wired to `--dashboard`.

---

## 26. AI Intelligence

`scanner/ai.py` — OpenAI-compatible chat client (configurable endpoint/model/key via config
or `OPENAI_API_KEY`/`OPENAI_BASE_URL`). `summarize(findings)`, `explain(finding)`, and
`prioritize(findings)`. Every method has a deterministic **heuristic fallback** so it works
with no API key (`enabled()` gates the network path).

---

## 27. Third-Party Integrations

`scanner/integrations.py` — real HTTP integrations, each audited and fault-tolerant:
- **GitHub Issues** (`github_issue`), **Jira** (`jira_issue`) — fall back to local file
  tickets when unconfigured.
- **Slack** (`slack`), generic **webhook** (`send_webhook`).
- **SIEM / Splunk HEC** (`to_siem`).
- `file_ticket` always persists a JSON copy under `reports/integrations/`.

---

## 28. Distributed Worker & Job Queue

`scanner/worker.py` + `Job` entity. `Worker.run_once()` claims one queued job
(`claim_job`), runs the async runner, and marks done/failed with a summary;
`run_until_empty(max_jobs)` drains the queue. `Database.enqueue_job` is called by
`POST /api/scans`, enabling multi-worker distributed scanning.

---

## 29. Resumable State & Checkpointing

`scanner/state.py`. `ScanState` keeps per-host completed/records in
`reports/state_<root>.json` with **atomic writes** (temp file + `os.replace`). `load`,
`is_done`, `mark_done`, `record`, `checkpoint`, `results`. Controlled by `resume` /
`--no-resume`.

---

## 30. Audit Logging

`scanner/audit.py`. `AuditLog.write(event, **fields)` appends timestamped JSONL to
`reports/audit.jsonl` (thread-locked). `tail(limit)` returns the most recent records
(powers `GET /api/audit`). Every module audits its key actions and errors.

---

## 31. Testing

`tests/` — four pytest suites (26 tests, all passing) plus `mock_server.py` (a real local
HTTP server) and `fixtures/`:

- **test_phase1** — scope in/out, fingerprint matching, report generation.
- **test_phase2** — config, state/resume, queue, metrics, fixtures.
- **test_phase3** — risk scoring, assets, monitor, plugins, FP reduction, report formats.
- **test_phase4** — DB persistence, auth/RBAC, orgs, API router+app, integrations, AI
  fallback, dashboard render, worker queue.

Run with: `python -m pytest tests/ -q`.

---

## 32. Deployment

- **`Dockerfile`** — containerized build.
- **`requirements.txt`** — pinned professional stack.
- **Config** via `config.yaml` + env (AI keys, notify secrets).
- **Logging** via `rich` console + JSONL audit log.
- **Backup** via `python -m scanner.main platform --backup <path>` (SQLite copy).
- **Server mode** via `--serve` (uvicorn) and `--metrics-port` (Prometheus).

---

## 33. Dependencies

`fastapi`, `uvicorn`, `sqlalchemy`, `alembic`, `pydantic`, `httpx`, `dnspython`,
`cryptography`, `PyJWT`, `passlib[bcrypt]`, `reportlab`, `playwright`, `jinja2`, `click`,
`rich`, `pyyaml`, `pytest`, `pytest-asyncio`.

---

## 34. End-to-End Scan Lifecycle

1. `load_config` validates YAML → `Config`.
2. Build `AuditLog`, `Report`, `Scope`, `FingerprintDB` (+ plugins/custom).
3. `scope.enforce(root)` legal gate.
4. `detect_wildcard` → `discover` (passive+active) → `metrics.inc`.
5. Resume check → `ScanQueue.run` resolves records (retry pass on failures).
6. `Verifier.run` verifies candidates (HTTP + TLS + screenshots) + FP reduction.
7. `risk.enrich` scores findings.
8. Checkpoint, asset inventory, monitor diff, notifications.
9. Persist to DB (domains/scans/subdomains/findings).
10. Write 7 report formats; optional dashboard; optional API serve; optional metrics.

---

## 35. Quick Reference Tables

**Status values**: `vulnerable`, `needs_manual_verification`, `not_vulnerable`,
`no_fingerprint_match`.

**Severity values**: `informational`, `low`, `medium`, `high`, `critical`.

**Confidence values**: `high`, `medium`, `low`.

**Speed presets**: fast (200/0.0), normal (50/0.0), deep (10/0.5s).

**Report formats**: JSON, CSV, Markdown, HTML, XML, SARIF, PDF.

**API auth**: `X-API-Key` header (or Bearer JWT from `/api/login`); RBAC roles
admin/operator/viewer; 120 req/60s rate limit.

**Legal**: edit `scope.allow` in `config.yaml` (currently `example.com`) to a real
in-scope root before scanning; start with `--passive`.

---

# Enterprise Upgrade (Phase 5)

Module-by-module production hardening added on top of the base platform. All covered by
`tests/test_phase5.py` (13 tests); full suite = **39 passing**.

## Module 1 — Scanning Engine (`queue.py`)
- `ScanStats` live statistics: total/completed/failed/in_progress, `progress_pct`,
  `remaining`, `elapsed`, `to_dict()`.
- **Prioritization**: `add(host, priority)` + `prioritize(mapping)`; `_ordered()` runs
  high priority first (stable).
- **Resource limits**: `max_hosts` cap.
- **Progress tracking**: `on_progress(ScanStats)` callback (wired into `main.py`).
- **Retry system**: `RetryableError` → host routed to retry pass; `retry_delay(attempt)`
  exponential backoff with cap.

## Module 2 — Database (`db.py`)
- `health_check()` (connectivity + schema + size + counts), `vacuum()`.
- `purge_old_scans(retention_days)` data-retention job (deletes findings then scans).
- `restore(src)` (engine-safe), `get_scan`, `list_jobs`, `get_job`, `list_users`.
- Indexes on hot columns (subdomains, findings, scans, users, jobs) for scale.

## Module 3 — Dashboard (`web.py`)
- **Self-hosted, zero CDN** (air-gap safe): inline SVG doughnut + bar charts.
- Sections: Overview, Findings, Scans, Assets, Reports, Users, Roles, Settings.
- Uses `list_users`, `list_subdomains`, `list_reports`, `list_scans`.

## Module 4 — Auth & Security (`auth.py`, `db.py`)
- **Password policy** (`validate_password_policy`, 12+ chars, upper/lower/digit/symbol).
- **TOTP 2FA** (RFC 6238, stdlib): `generate_totp_secret`, `totp_now`, `verify_totp`,
  `totp_uri`, `enroll_totp`, `disable_totp`; login is 2FA-aware.
- **Account lockout** after 5 failures (15 min).
- **Session management**: `AuthSession` table; `create/revoke/list/valid` session.
- **Password reset**: `PasswordReset` table; `request_reset` + `reset_password`.
- New tables: `auth_sessions`, `password_resets`; User gains totp/lockout columns.

## Module 5 — Asset Management (`assets.py`)
- Criticality levels, classification, grouping, notes, relationships, and
  `risk_rank()` (severity × criticality).

## Module 6 — Finding Workflow (`findings.py`, `db.py`)
- Lifecycle state machine: new→reviewing→confirmed→assigned→fixed→verified→closed
  (`transition` with validation).
- Assignment, severity changes, remediation, comments (internal/external), immutable
  timeline, kanban `board()`. New tables: `finding_comments`, `finding_events`.

## Module 7 — Reporting (`report.py`)
- `save_executive()` non-technical summary; `compare()` added/removed/changed/new-risk.

## Module 8 — Monitoring (`monitor.py`)
- `ScanScheduler`: persistent interval schedules, `due()`, `next_run()`, `unschedule()`.

## Module 9 — Logging (`audit.py`)
- `StructuredLogger` JSON logs with size rotation + `close()`; `AuditLog` rotation +
  `count()`.

## Module 10 — Configuration (`config.py`)
- `validate_config`, `SCAN_PROFILES`/`ENVIRONMENT_PROFILES`, `apply_profile`,
  `export_config`, `backup_config`.

## Module 11 — Fingerprints (`fingerprints.py`, `config.yaml`)
- `Fingerprint.version` + `validate()`; `FingerprintDB.validate_all()`, `version()`,
  `build()`; DB enlarged to 37 signatures.

## Module 12 — API (`api.py`)
- Structured error handlers, `/api/version`, `/api/health`, audit hooks on login/errors.

## Module 13 — CLI (`main.py`)
- Command groups: `scan`, `config` (show/validate/export/profile/backup),
  `db` (stats/health/backup/restore/purge), `report` (dashboard), `serve`, `worker`,
  `platform`. Default (no subcommand) still runs a scan.

## Module 14 — Deployment
- Hardened `Dockerfile` (3.13, non-root, healthcheck, Playwright),
  `docker-compose.yml` (scanner + worker), `scripts/backup.sh`, `scripts/restore.sh`.

## Module 15 — Testing
- `tests/test_phase5.py` (13 tests) across all modules; total 39 passing.