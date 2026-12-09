# Enumerator Pentester's Handbook - Book Outline

**Target**: 300-400 pages (practical reference, not methodology tome)
**Audience**: Pentesters, red teamers, security consultants
**Format**: Markdown chapters → DOCX via pandoc
**Approach**: Phase-based workflow with commands embedded throughout

---

## Book Structure

### Part I: Foundation (Chapters 1-2)
| Chapter | Title | Pages | Focus |
|---------|-------|-------|-------|
| 1 | Configuration & Environment Setup | 25 | All config options, engagement setup, auth, scope, API keys |
| 2 | Passive Reconnaissance | 35 | DNS, SSL, cloud, WHOIS, CT logs - zero-touch intel |

### Part II: Discovery & Mapping (Chapters 3-5)
| Chapter | Title | Pages | Focus |
|---------|-------|-------|-------|
| 3 | Active Reconnaissance | 30 | Port scanning, service enum, HTTP endpoints, tech detection |
| 4 | Web Application Mapping | 35 | Crawling, JS analysis, API discovery, client-side surface |
| 5 | Vulnerability Scanning | 40 | All 35 Security Checks V2 categories with workflows |

### Part III: Deep Testing (Chapters 6-9)
| Chapter | Title | Pages | Focus |
|---------|-------|-------|-------|
| 6 | Client-Side Security Testing | 30 | CSP, XSS, prototype pollution, DOM, storage, SW, WASM |
| 7 | Business Logic & Supply Chain | 25 | AuthZ bypass, IDOR, race conditions, dependencies |
| 8 | Browser Automation & Dynamic Analysis | 30 | Authenticated crawling, SPA analysis, screenshots |
| 9 | Network & Infrastructure | 25 | Internal network, SSL/TLS, AD, Kubernetes |

### Part IV: Advanced Operations (Chapters 10-11)
| Chapter | Title | Pages | Focus |
|---------|-------|-------|-------|
| 10 | Cloud Assets & OOB Testing | 25 | S3/GCS/Azure, SSRF/XXE/deserialization confirmation |
| 11 | Intelligence Correlation & Attack Paths | 30 | Knowledge graph, scoring, hypotheses, path analysis |

### Part V: Operations & Delivery (Chapters 12-13)
| Chapter | Title | Pages | Focus |
|---------|-------|-------|-------|
| 12 | Finding Management & Reporting | 30 | Workflow, evidence, templates, Bugcrowd reports |
| 13 | Automation, Monitoring & Distributed Ops | 25 | Workflows, scheduling, worker fleet, CI/CD |

---

## Chapter Template

Each chapter follows:
```
# Chapter N: Title

## Phase Overview
- When in engagement lifecycle
- Prerequisites
- Time estimates

## Configuration Prerequisites
- Config flags needed
- Auth profiles
- Scope rules

## Command Reference Table
| Goal | Command | Key Flags | Output |
|------|---------|-----------|--------|

## Step-by-Step Workflows
### Workflow 1: [Name]
```bash
# Commands with expected output
```

### Workflow 2: [Name]
...

## Pro Tips & Gotchas
- Common mistakes
- Performance tuning
- False positive reduction

## Integration with Next Phase
- What outputs feed into next chapter
- Handoff artifacts
```

---

## Phase Flow Diagram

```
┌─────────────────┐
│  Ch 1: Config   │ ──► engagement.yaml, auth profiles, scope, API keys
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Ch 2: Passive  │ ──► subdomains, certs, cloud assets, infra map
│  Recon          │     (no target interaction)
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Ch 3: Active   │ ──► open ports, services, HTTP endpoints, tech stack
│  Recon          │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Ch 4: Web Map  │ ──► URLs, endpoints, JS files, API surface, CSP
│  App Mapping    │
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  Ch 5: Vuln     │ ──► findings across 35 check categories
│  Scanning       │
└────────┬────────┘
         │
         ▼
┌─────────────────┐     ┌──────────────────┐
│  Ch 6: Client-  │     │  Ch 7: Biz Logic │
│  Side Testing   │     │  & Supply Chain  │
└────────┬────────┘     └────────┬─────────┘
         │                       │
         ▼                       ▼
┌─────────────────────────────────────┐
│  Ch 8: Browser Automation           │ ──► authenticated surface, SPA state
└────────┬────────────────────────────┘
         │
         ▼
┌─────────────────┐     ┌──────────────────┐
│  Ch 9: Network  │     │  Ch 10: Cloud/   │
│  & Infra        │     │  OOB Testing     │
└────────┬────────┘     └────────┬─────────┘
         │                       │
         ▼                       ▼
┌─────────────────────────────────────┐
│  Ch 11: Intel Correlation           │ ──► attack paths, hypotheses, priorities
│  & Attack Paths                     │
└────────┬────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────┐
│  Ch 12: Findings & Reports          │ ──► triaged findings, evidence, client reports
└────────┬────────────────────────────┘
         │
         ▼
┌─────────────────────────────────────┐
│  Ch 13: Automation & Ops            │ ──► scheduled scans, CI/CD, team workflows
└─────────────────────────────────────┘
```

---

## Command Index (Appendix)

Every command in the book gets an entry:
- Command syntax
- Chapter reference
- Common flags
- Output format
- Related commands

---

## Build Pipeline

```bash
# Generate DOCX
python book/build_book.py --output Enumerator_Pentester_Handbook.docx

# Generate PDF (via pandoc)
python book/build_book.py --output Enumerator_Pentester_Handbook.pdf --format pdf

# Generate HTML book
python book/build_book.py --output book_html/ --format html
```