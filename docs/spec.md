# Subdomain Takeover Scanner — Master Specification

**Type:** Professional Bug Bounty / Security Tooling
**Primary target platform:** Bugcrowd (also HackerOne, Intigriti)
**Language:** Python 3.11+
**Goal:** A professional-grade subdomain takeover scanner covering the full feature catalog in Section 14 — discover, resolve, fingerprint, verify, risk-score, monitor, manage assets, report, and serve via CLI/API/dashboard — that earns bounties while staying strictly in-scope.

---

## 1. Overview

A subdomain takeover occurs when a DNS record (usually a CNAME) still points to a third-party service (GitHub Pages, Heroku, AWS S3, Shopify, Zendesk, Fastly, etc.) after the owner stopped using that resource. If the service lets anyone claim an unused name, an attacker can register it and serve their own content from the victim's subdomain — enabling phishing, cookie theft, OAuth hijacking, and reputational damage. It is one of the most consistently rewarded bug classes on Bugcrowd/HackerOne.

This tool automates the entire pipeline and outputs evidence packages ready for a bounty report, at professional/enterprise scale.

### Why this tool is worth building
- Low false-positive rate when fingerprints are accurate.
- Scales to thousands of subdomains per scan.
- Core engine is reusable across every program.
- Produces clear, screenshot-able proof-of-concept for reports.

---

## 2. Goals & Non-Goals

### Goals
- Accurate, low-false-positive takeover detection across 25+ service fingerprints.
- Strict in-scope enforcement (legal safety).
- Evidence capture suitable for direct bounty submission.
- Extensible fingerprint database that stays current.
- Resumable, rate-limited, auditable scans at scale.
- Asset inventory, continuous monitoring, risk scoring, reporting (HTML/PDF), dashboard, REST API, notifications, RBAC, and enterprise multi-user support (later phases).

### Non-Goals
- Active exploitation beyond proof-of-claim.
- Automated claiming of resources (manual, per program rules).

---

## 3. Legal & Ethical Use (binding constraints)

- Only scan domains you own or that are explicitly in-scope on a program you have joined.
- Read each program's scope and rules of engagement before running.
- Passive discovery (crt.sh, OSINT) is low-risk — queries public logs, not the target.
- Active DNS brute-force and HTTP verification touch target infrastructure — must stay in scope and within rate limits.
- Never exploit a confirmed takeover beyond proving it is possible.
- Keep a full audit log of every scan as evidence of good-faith, authorized testing.

---

## 4. Core Scanning Pipeline

### Stage 1 — Target input
- Single root domain, file of roots, or bulk input.
- Explicit in-scope allow-list and exclusion list, enforced before any request leaves the tool.

### Stage 2 — Subdomain discovery (passive + active, merged)
- **Passive:** crt.sh, passive DNS, DNS history, search-engine OSINT, public datasets, third-party APIs (SecurityTrails, VirusTotal, Anubis, RapidDNS, BufferOver, Wayback), cloud asset discovery, reverse DNS.
- **Active:** async DNS brute-force, custom/built-in wordlists, recursive discovery, permutation + mutation engine (char replacement, number variation), environment discovery (dev/staging/test/beta/prod/old/backup).
- **AXFR attempt** against discovered NS.
- Merge and deduplicate.

### Stage 3 — DNS analysis
- A, AAAA, CNAME, MX, NS, TXT, SOA, CAA records; DNSSEC detection; propagation checking; DNS history comparison; dangling/broken DNS detection; **wildcard DNS detection** pre-check.

### Stage 4 — CNAME takeover detection
- Multi-level CNAME chain following; dangling CNAME detection; expired cloud resource + unclaimed service detection; provider identification; ownership verification; change monitoring; dependency mapping.

### Stage 5 — Fingerprinting + HTTP/TLS analysis
- Service fingerprinting across cloud/hosting/SaaS providers (Section 14.5).
- HTTP/HTTPS detection, status/header analysis, server banner, redirect chain, page title, body + provider-error detection, custom signatures.
- TLS/SSL: cert inspection, issuer, expiry, SAN, mismatch, self-signed, weak TLS, CT lookup, historical certs.

### Stage 6 — Verification + false-positive reduction
- Automated verification, evidence collection (DNS + HTTP + screenshot), provider confirmation, manual mode, confidence scoring.
- FP reduction: confidence scoring, multi-evidence correlation, wildcard/CDN/shared-hosting/parking/default-page filtering, temp-error filtering, provider validation rules.

### Stage 7 — Risk assessment
- Risk classification, severity + confidence + business-impact + exploitability scoring, asset priority ranking (Informational→Critical).

### Stage 8 — Evidence + reporting
- Raw HTTP/DNS evidence, screenshots, JSON/CSV/HTML/PDF/XML reports, executive + technical sections, remediation.

---

## 5. Fingerprint Database

- Editable, versioned YAML — not hardcoded. Per entry: `service`, `cname_pattern`, `fingerprint`, `http_status`, `confidence`, optional `body_hash`, `headers`, `redirect_chain`.
- Confidence tiers route high→auto-flag, medium/low→manual review.
- Sources: `can-i-take-over-xyz` (~70+ services) + vendor docs.
- Fixture tests + scheduled staleness CI.
- **Fingerprint management:** custom fingerprints, updates, provider templates, signature testing, community sharing.

---

## 6. Output & Reporting

- Live TUI progress (rich).
- JSON (typed), CSV, **HTML, PDF, XML**, Markdown, **SARIF**.
- Scan summary + diff vs previous scan.
- Report content: executive summary, technical findings, evidence, DNS/HTTP info, screenshots, risk ratings, remediation.

---

## 7. Robustness & Ops

- Scope hard-fail (never warn-and-continue).
- Rate limiting: concurrency cap, per-request delay, backoff on 429/503, respect `Retry-After`; **configurable scan speed (fast/normal/deep), proxy support, IPv4/IPv6, distributed scanning**.
- Reliability: retry/backoff, resumable scans, pause/resume/cancel, retry-failed, timeout mgmt, in-run caching, **scan queue management**.
- Pydantic config validation; Prometheus metrics; Docker + pipx/PyPI; version management; automatic updates; backup/restore; HA; error reporting; docs.

---

## 8. Monetization Paths

1. **Bug bounty (fastest):** in-scope Bugcrowd/HackerOne/Intigriti. ~$50 (low) to $1,000–$10,000+ (high).
2. **Freelance/consulting:** SMB exposure audits, one-time or monthly.
3. **SaaS subscription:** hosted continuous monitoring + alerts.
4. **Reputation compounding:** writeups → private invites.

---

## 9. Tech Stack & Architecture

**Language:** Python 3.11+
**Libraries:** `dnspython`, `httpx`/`aiohttp`, `asyncio`, `requests`, `rich`/`click`, `PyYAML`, `jinja2`, `pydantic`, `playwright` (screenshots), `fastapi`+`uvicorn` (API/dashboard), `sqlalchemy` (DB), `weasyprint`/`reportlab` (PDF), `cryptography` (TLS).

**Module layout (target):**
```
scanner/
├── discovery.py      # passive (multi-source) + active + permutation + mutation + AXFR
├── resolver.py       # full DNS analysis, wildcard detection, chain following
├── fingerprints.py   # YAML DB + multi-signal + chain-aware matching
├── verifier.py       # HTTP + TLS analysis, verification, FP reduction
├── risk.py           # severity/confidence/impact scoring
├── report.py         # JSON/CSV/HTML/PDF/XML/Markdown/SARIF + diff
├── scope.py          # hard-fail enforcement
├── audit.py          # JSONL audit log
├── state.py          # resumable checkpoints + queue
├── config.py         # pydantic validation
├── metrics.py        # Prometheus metrics
├── assets.py         # asset/domain inventory
├── monitor.py        # continuous monitoring + change detection
├── notify.py         # email/slack/discord/teams/webhook/SIEM
├── api.py            # REST API + webhooks
├── auth.py           # users, RBAC, API keys, sessions
├── ai.py             # AI explanations/remediation/prioritization
├── plugins.py        # plugin system + custom modules/rules
├── config.yaml       # fingerprint DB + settings
└── main.py           # CLI entrypoint
web/                  # dashboard (Phase 4)
tests/                # fixtures + unit/integration
```

---

## 10. Testing & CI

- Fingerprint fixture tests (captured responses per service).
- Integration test vs local mock server.
- Fingerprint staleness CI (scheduled re-capture).
- Resume/wildcard/config-validation tests.
- Unit testing framework + API documentation (developer features).

---

## 11. Build Phases

```mermaid
flowchart LR
    A[Phase 1: Core CLI engine] --> B[Phase 2: Robustness + accuracy]
    B --> C[Phase 3: Pro engine + assets + monitor]
    C --> D[Phase 4: Platform - API, DB, dashboard, enterprise, AI]
```

- **Phase 1 (DONE):** scope hard-fail, resolver + wildcard, fingerprints YAML + confidence, verifier multi-signal, report JSON/CSV/MD, CLI, passive (crt.sh) + active brute-force, evidence + JSONL audit, fixture/mock tests.
- **Phase 2:** resumable scans, pydantic validation, reliability (pooling/cache/backpressure), multi-signal + chain-aware + wildcard downgrade, SARIF, metrics, fixture suite, pause/resume/cancel, retry-failed, scan speed modes, proxy, IPv6, queue mgmt.
- **Phase 3:** full DNS analysis suite, TLS analysis, risk scoring, FP-reduction system, asset inventory, continuous monitoring + diff, HTML/PDF/XML reports, screenshots, expanded OSINT sources, plugin system, Docker/packaging, staleness CI, notifications (email/slack/discord/webhook).
- **Phase 4:** REST API + auth + API keys + webhooks, database system, dashboard + visualization (graphs/timeline/heatmap), RBAC + admin panel + multi-user/orgs/teams + compliance + ticket integration, integrations (Jira/GitHub/GitLab/Slack/SIEM/Splunk/Elasticsearch), AI features, distributed scanning, HA/backup/restore, auto-updates.

---

## 12. Bugcrowd Submission Workflow

1. Choose programs with `*.example.com` wildcard in-scope.
2. Run `--passive` first.
3. Active scan within rate limits; scope hard-fail keeps you compliant.
4. Manually triage "needs manual verification."
5. Capture evidence (screenshot + raw response).
6. Submit in Bugcrowd format: title, VRT category (Server Security Misconfiguration → Subdomain Takeover), repro, PoC, impact.

---

## 13. Success Criteria

- Detects known takeovers in fixture set with zero high-confidence false positives.
- 100% of out-of-scope requests blocked (tested).
- Submission-ready report + evidence per finding.
- Resumable after interruption without data loss.
- Fingerprint DB updatable without code changes.
- Scales to 50k+ hosts with flat memory.

---

## 14. Complete Professional Feature Catalog

The full universe of features the finished product will cover. Each item maps to a phase in Section 11.

### 14.1 Core Scanning Engine
Multi-threaded scanning; asynchronous engine; configurable scan speed; fast/normal/deep scan modes; scan queue management; pause/resume; cancel running scans; retry failed scans; timeout management; rate limiting; proxy support; IPv4 support; IPv6 support; distributed scanning support. *(Phase 1 async + rate limit; Phase 2 queue/pause/resume/speed/proxy/IPv6; Phase 4 distributed.)*

### 14.2 Subdomain Discovery Engine
**Passive:** Certificate Transparency; passive DNS; DNS history; search-engine discovery; public datasets; third-party API integration; cloud asset discovery; reverse DNS. **Active:** DNS brute forcing; custom wordlists; built-in wordlists; recursive discovery; permutation generation; mutation engine; character replacement; number variation; environment discovery (dev/staging/test/beta/production/old/backup). *(Phase 1 crt.sh + brute + permutation; Phase 3 expanded OSINT + mutation + recursive + env.)*

### 14.3 DNS Analysis Engine
A, AAAA, CNAME, MX, NS, TXT, SOA, CAA analysis; DNSSEC detection; propagation checking; history comparison; dangling DNS; broken DNS; wildcard DNS. *(Phase 1 wildcard + CNAME; Phase 3 full record suite + DNSSEC + history.)*

### 14.4 CNAME Takeover Detection
CNAME chain resolution; multi-level following; dangling CNAME; expired cloud resource; unclaimed service; provider identification; ownership verification; change monitoring; dependency mapping. *(Phase 1 chain; Phase 3 dangling/ownership/monitoring/mapping.)*

### 14.5 Service Fingerprinting System
**Cloud:** AWS S3, AWS CloudFront, Azure App Service, Azure Blob, GCS. **Hosting:** GitHub Pages, GitLab Pages, Heroku, Netlify, Vercel, Firebase, Fastly, Pantheon. **SaaS:** Shopify, Zendesk, Salesforce, HelpScout, Statuspage, Intercom. *(Phase 1 20 starter; Phase 3 full catalog.)*

### 14.6 HTTP Analysis Engine
HTTP/HTTPS detection; status analysis; header analysis; server fingerprinting; banner grabbing; redirect chain; page title; body analysis; error detection; provider-specific errors; custom signatures; content comparison. *(Phase 1 basic; Phase 3 full.)*

### 14.7 TLS/SSL Analysis
Cert inspection; issuer; expiry; SAN; mismatch; self-signed; weak TLS; CT lookup; historical certs. *(Phase 3.)*

### 14.8 Takeover Verification System
Automated verification; evidence collection (DNS/HTTP); screenshot capture; provider confirmation; manual mode; confidence scoring; verification reports. *(Phase 1 core; Phase 3 screenshots + provider confirmation.)*

### 14.9 False Positive Reduction
Confidence scoring; multi-evidence correlation; wildcard filtering; CDN detection; shared hosting detection; parking page detection; default page detection; temporary error filtering; provider validation rules. *(Phase 2 wildcard + multi-signal; Phase 3 CDN/parking/shared/default.)*

### 14.10 Risk Assessment Engine
Risk classification; severity scoring; confidence scoring; business impact; exploitability; asset priority ranking; levels Informational/Low/Medium/High/Critical. *(Phase 3.)*

### 14.11 Continuous Monitoring
Scheduled scans; continuous monitoring; DNS change monitoring; new/removed subdomain detection; new takeover risk detection; historical comparison; change timeline; alert generation. *(Phase 3 monitoring + diff; Phase 4 scheduling at platform scale.)*

### 14.12 Asset Management
Domain inventory; subdomain inventory; asset tagging; ownership tracking; environment classification; cloud provider mapping; relationship mapping; history tracking. *(Phase 3.)*

### 14.13 Reporting System
**Formats:** JSON, CSV, HTML, PDF, XML (+ SARIF). **Content:** executive summary, technical findings, evidence, DNS info, HTTP info, screenshots, risk ratings, remediation. *(Phase 1 JSON/CSV/MD; Phase 2 SARIF; Phase 3 HTML/PDF/XML.)*

### 14.14 Dashboard
Overview; scan statistics; finding statistics; risk charts; asset charts; vulnerability trends; provider distribution; severity distribution; scan history. *(Phase 4.)*

### 14.15 Command Line Interface
Domain/file/bulk scanning; result export; fingerprint management; config management; scheduled scan management; thread/timeout/wordlist/output/depth controls. *(Phase 1 core; Phase 2-3 options.)*

### 14.16 API System
REST API; authentication; API keys; scan/results/asset/reporting endpoints; webhook support. *(Phase 4.)*

### 14.17 Database System
Store domains, subdomains, DNS records, scan results, findings, evidence, fingerprints, users, reports, notifications. *(Phase 4.)*

### 14.18 Notification System
Email, Slack, Discord, Microsoft Teams, webhook, SIEM notifications. *(Phase 3 email/slack/discord/webhook; Phase 4 teams/SIEM.)*

### 14.19 Authentication & Security
User accounts; RBAC; admin panel; API key management; audit logging; data encryption; secure credential storage; session management. *(Phase 4; audit log from Phase 1.)*

### 14.20 Fingerprint Management
Fingerprint DB; custom fingerprints; updates; provider templates; signature testing; community sharing. *(Phase 1 DB; Phase 3 management + sharing.)*

### 14.21 Enterprise Features
Multi-user; multiple organizations; team collaboration; multiple projects; user permissions; compliance reporting; asset ownership workflow; ticket integration. *(Phase 4.)*

### 14.22 Integrations
Jira, GitHub Issues, GitLab Issues, Slack, SIEM, Splunk, Elasticsearch. *(Phase 4.)*

### 14.23 AI Intelligence Features
AI finding explanations; remediation suggestions; risk prediction; automated report summaries; attack surface analysis; finding prioritization. *(Phase 4.)*

### 14.24 Visualization
DNS relationship graph; CNAME chain visualization; asset relationship graph; timeline; risk heatmap; attack surface map. *(Phase 4.)*

### 14.25 Developer Features
Plugin system; custom scanner modules; custom detection rules; custom provider fingerprints; configuration files; debug mode; logging; unit testing framework; API documentation. *(Phase 3 plugins/debug; Phase 4 API docs.)*

### 14.26 Professional Product Features
Docker support; cloud deployment; automatic updates; version management; performance monitoring; error reporting; metrics collection; documentation system; backup and restore; high availability. *(Phase 3 Docker/metrics; Phase 4 HA/backup/auto-update.)*