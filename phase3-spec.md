# Phase 3 Specification — What Will Be Built

**Status:** Planned (not yet implemented).
**Depends on:** Phase 2 (planned).
**Theme:** Professional engine + assets + monitoring. Complete the scanning/analysis depth, add risk scoring, asset inventory, continuous monitoring, richer reporting, screenshots, expanded OSINT, plugin system, Docker, and notifications.

---

## 1. Goals

- Complete the **full DNS analysis suite**, **TLS/SSL analysis**, and **full HTTP analysis**.
- Add **risk assessment** (severity/confidence/impact/exploitability, asset priority).
- Add **false-positive reduction** beyond wildcard (CDN, shared hosting, parking, default pages).
- Add **asset management** (domain/subdomain inventory, tagging, ownership, provider mapping, history).
- Add **continuous monitoring** + diff + change timeline + alerts.
- Rich reporting: **HTML, PDF, XML** + screenshots.
- Expanded **passive OSINT** + **mutation engine** + **recursive** + **environment discovery**.
- **Plugin system**, **Docker/packaging**, **fingerprint staleness CI**, **notifications** (email/Slack/Discord/webhook).

## 2. Non-Goals (Phase 3)

- No REST API, DB backend, dashboard, RBAC, enterprise, AI (Phase 4).

---

## 3. Feature Set

### 3.1 Full DNS analysis (`resolver.py`)
- A, AAAA, CNAME, MX, NS, TXT, SOA, CAA record collection per host.
- DNSSEC detection (AD flag / RRSIG presence), propagation checking (multi-resolver), DNS history comparison, dangling + broken DNS detection.

### 3.2 CNAME takeover depth (`resolver.py`, `verifier.py`)
- Dangling CNAME, expired cloud resource, unclaimed service detection, provider ID, ownership verification, change monitoring hooks, dependency mapping.

### 3.3 HTTP + TLS analysis (`verifier.py`, new `tls.py`)
- Server banner, page title, redirect chain, content comparison, provider-specific error detection, custom signatures.
- TLS: cert inspection, issuer, expiry, SAN, mismatch, self-signed, weak TLS, CT lookup, historical certs (`cryptography`).

### 3.4 Risk assessment (`risk.py` — new)
- Severity (Informational→Critical), confidence, business impact, exploitability, asset priority ranking; feeds report + dashboard.

### 3.5 False-positive reduction (`verifier.py`)
- CDN detection, shared hosting detection, parking page detection, default page detection, temporary error filtering, provider validation rules; multi-evidence correlation.

### 3.6 Asset management (`assets.py` — new)
- Domain/subdomain inventory, tagging, ownership, environment classification, cloud provider mapping, relationship + history tracking (file-backed in Phase 3; DB in Phase 4).

### 3.7 Continuous monitoring (`monitor.py` — new)
- Scheduled scans, DNS change monitoring, new/removed subdomain detection, new takeover risk detection, historical comparison, change timeline, alert generation.

### 3.8 Reporting (`report.py`)
- HTML (jinja2), PDF (`weasyprint`/`reportlab`), XML; screenshots via Playwright; executive + technical sections, evidence, risk ratings, remediation.

### 3.9 Discovery expansion (`discovery.py`)
- Passive DNS, DNS history, search-engine OSINT, public datasets, cloud asset discovery, reverse DNS, extra APIs (Anubis, RapidDNS, BufferOver).
- Mutation engine (char replacement, number variation), recursive discovery, environment discovery (dev/staging/test/beta/prod/old/backup).

### 3.10 Fingerprint management (`fingerprints.py`, `plugins.py`)
- Custom fingerprints, updates, provider templates, signature testing, community sharing format.
- Plugin system (`importlib.metadata` entrypoints) for custom scanner modules + detection rules + provider fingerprints.

### 3.11 Notifications (`notify.py` — new)
- Email, Slack, Discord, webhook on new confirmed vuln / monitoring alert.

### 3.12 Ops
- Docker support, debug mode, logging system, fingerprint staleness CI job.

---

## 4. New / Changed Files

```
scanner/
├── tls.py            # NEW — TLS/SSL analysis
├── risk.py           # NEW — scoring
├── assets.py         # NEW — inventory
├── monitor.py        # NEW — continuous monitoring + diff
├── notify.py         # NEW — notifications
├── plugins.py        # NEW — plugin system
├── resolver.py       # EDIT — full DNS suite, DNSSEC, history
├── verifier.py       # EDIT — HTTP/TLS depth, FP reduction
├── discovery.py      # EDIT — expanded OSINT, mutation, recursive, env
├── fingerprints.py   # EDIT — management + templates
├── report.py         # EDIT — HTML/PDF/XML + screenshots
└── main.py           # EDIT — new flags
tests/                # EDIT — TLS, risk, FP, monitor tests
Dockerfile            # NEW
```

---

## 5. Acceptance Criteria

- All record types (A/AAAA/CNAME/MX/NS/TXT/SOA/CAA) collected and in JSON report.
- TLS analysis flags expired/mismatch/self-signed/weak certs on test fixtures.
- Risk score + severity assigned to every finding; report groups by severity.
- CDN/parking/shared-hosting filters suppress known-benign fixtures.
- Asset inventory + change timeline produced across two scheduled runs.
- HTML + PDF + XML reports generated with screenshots.
- Plugin loads a custom fingerprint without code change.
- All Phase 1–2 tests still pass.

---

## 6. Build Order

1. `resolver.py` full DNS suite + `tls.py`.
2. `verifier.py` HTTP/TLS depth + FP reduction.
3. `risk.py` + `assets.py`.
4. `monitor.py` + `notify.py`.
5. `report.py` HTML/PDF/XML + screenshots.
6. `discovery.py` expansion + `plugins.py`.
7. Dockerfile + staleness CI.

## 7. Catalog Coverage

Completes: 14.2 (full), 14.3 (full), 14.4 (full), 14.5 (full catalog), 14.6 (full), 14.7 (TLS), 14.8 (screenshots/provider confirmation), 14.9 (full), 14.10 (risk), 14.11 (monitoring), 14.12 (assets), 14.13 (HTML/PDF/XML), 14.18 (email/slack/discord/webhook), 14.20 (management), 14.25 (plugins/debug), 14.26 (Docker).

Remaining → Phase 4: 14.14 dashboard, 14.16 API, 14.17 DB, 14.19 auth/RBAC, 14.21 enterprise, 14.22 integrations, 14.23 AI, 14.24 visualization, 14.26 HA/backup/auto-update, distributed scanning.