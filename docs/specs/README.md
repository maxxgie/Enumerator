# Bug Bounty Research Platform — Extension Specifications

This directory specifies the 22 modules that extend the existing Subdomain Takeover Scanner into a self-hosted Bug Bounty Research Platform. The existing scanner is preserved; every module below is additive and integrates through the existing `scanner/` package layout (`core`, `discovery`, `verify`, `risk`, `reporting`, `platform`).

## Pipeline

```mermaid
flowchart LR
  P[01 Program & Scope] --> R[03 Recon Engine]
  R --> A[02 Asset Intelligence]
  A --> C[04 Web Crawler]
  C --> H[05 HTTP Analysis]
  C --> J[06 JS Analyzer]
  C --> API[07 API Testing]
  API --> AC[08 Access Control]
  API --> AU[09 Auth Security]
  H --> V[10 Vuln Research]
  J --> V
  API --> V
  AC --> V
  AU --> V
  V --> B[11 Browser Automation]
  B --> VAL[12 Validation Engine]
  V --> VAL
  VAL --> F[13 Finding Management]
  F --> E[14 Evidence]
  E --> REP[15 Bugcrowd Reports]
  A --> T[16 Tech Intelligence]
  T --> V
  F --> KB[17 Knowledge Base]
  KB --> V
  WF[18 Automation Workflow] --> R
  WF --> C
  WF --> V
  D[19 Dashboard] --> P
  D --> A
  D --> F
  D --> E
  D --> REP
  AN[20 Analytics] --> D
  SEC[21 Security & Quality] -.-> P
  SEC -.-> F
  SEC -.-> E
```

## Module index

| # | Module | Spec |
|---|--------|------|
| 01 | Program & Scope Management | [spec.md](01-program-scope/spec.md) |
| 02 | Asset Intelligence Platform | [spec.md](02-asset-intelligence/spec.md) |
| 03 | Advanced Reconnaissance Engine | [spec.md](03-recon-engine/spec.md) |
| 04 | Professional Web Crawler | [spec.md](04-web-crawler/spec.md) |
| 05 | HTTP Security Analysis Engine | [spec.md](05-http-analysis/spec.md) |
| 06 | JavaScript Security Analyzer | [spec.md](06-js-analyzer/spec.md) |
| 07 | API Security Testing Platform | [spec.md](07-api-testing/spec.md) |
| 08 | Access Control Testing Module | [spec.md](08-access-control/spec.md) |
| 09 | Authentication Security Module | [spec.md](09-auth-security/spec.md) |
| 10 | Vulnerability Research Modules | [spec.md](10-vuln-research/spec.md) |
| 11 | Browser Automation Framework | [spec.md](11-browser-automation/spec.md) |
| 12 | Vulnerability Validation Engine | [spec.md](12-validation-engine/spec.md) |
| 13 | Finding Management System | [spec.md](13-finding-management/spec.md) |
| 14 | Evidence Management System | [spec.md](14-evidence/spec.md) |
| 15 | Bugcrowd Report Generation | [spec.md](15-reporting/spec.md) |
| 16 | Technology Intelligence Engine | [spec.md](16-tech-intelligence/spec.md) |
| 17 | Research Knowledge Base | [spec.md](17-knowledge-base/spec.md) |
| 18 | Automation Workflow Engine | [spec.md](18-automation/spec.md) |
| 19 | Dashboard Expansion | [spec.md](19-dashboard/spec.md) |
| 20 | Reporting & Analytics | [spec.md](20-analytics/spec.md) |
| 21 | Security & Quality Requirements | [spec.md](21-security-quality/spec.md) |
| 22 | Attack Surface Intelligence Engine | [spec.md](22-attack-surface-intelligence/spec.md) |

## Binding constraints

- Self-hosted; no mandatory external service.
- Preserve all existing scanner behavior, CLI commands, DB schema v4, and report formats.
- No placeholders, mocks, TODOs, or removed features in delivered code.
- Every module ships with tests and docs.
- Authorization gate remains fail-closed; all new active testing requires `--authorize` and matching program scope.