#!/usr/bin/env pwsh
# build_book.ps1 - Build the Enumerator Pentester's Handbook as DOCX (Windows)

$ErrorActionPreference = "Stop"

$BookDir = "book"
$OutputDir = "book/output"
$Chapters = @(
    "Ch01_Configuration.md"
    "Ch02_Passive_Reconnaissance.md"
    "Ch03_Active_Reconnaissance.md"
    "Ch04_Web_Application_Mapping.md"
    "Ch05_Vulnerability_Scanning.md"
    "Ch06_Client_Side_Security.md"
    "Ch07_Business_Logic_Supply_Chain.md"
    "Ch08_Browser_Automation.md"
    "Ch09_Network_Infrastructure.md"
    "Ch10_Cloud_OOB_Testing.md"
    "Ch11_Intelligence_Correlation.md"
    "Ch12_Finding_Management.md"
    "Ch13_Automation_Distributed.md"
)

Write-Host "[+] Checking prerequisites..."
try {
    pandoc --version | Out-Null
} catch {
    Write-Error "pandoc not found. Install: https://pandoc.org/installing.html"
    exit 1
}

Write-Host "[+] Creating output directory..."
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

Write-Host "[+] Building combined markdown..."
$CombinedPath = Join-Path $OutputDir "book_combined.md"

$Preamble = @'
---
title: "Enumerator Pentester's Handbook"
subtitle: "A Phase-Based Guide to Security Assessment Automation"
author: "Enumerator Team"
date: "$(Get-Date -Format 'MMMM yyyy')"
geometry: margin=1in
fontsize: 11pt
linestretch: 1.15
toc: true
toc-depth: 3
numbersections: true
header-includes:
  - \usepackage{fancyhdr}
  - \pagestyle{fancy}
  - \fancyhead[LE,RO]{\thepage}
  - \fancyhead[RE]{\leftmark}
  - \fancyhead[LO]{\rightmark}
  - \fancyfoot[C]{}
  - \renewcommand{\headrulewidth}{0.4pt}
  - \renewcommand{\footrulewidth}{0pt}
---

# Preface

The **Enumerator Pentester's Handbook** is the definitive guide to conducting comprehensive security assessments using the Enumerator platform. This book follows the natural workflow of a penetration test—from initial configuration through automated regression testing—with real CLI commands embedded throughout.

## Who This Book Is For

- **Penetration testers** seeking to automate and scale their assessments
- **Red teamers** building attack paths across hybrid environments
- **Security consultants** delivering consistent, evidence-based findings
- **DevSecOps engineers** integrating security into CI/CD pipelines
- **Blue teamers** understanding adversary tooling and detection opportunities

## How to Use This Book

Each chapter corresponds to a phase in the assessment lifecycle. Commands are **real and tested**—run them against your authorized targets. The book assumes:

1. Enumerator installed (`pip install enumerator` or binary)
2. Database initialized (`enumerator init`)
3. At least one program configured (`enumerator program create`)
4. Auth profiles for authenticated testing (`enumerator auth create`)

## Conventions

| Style | Meaning |
|-------|---------|
| `code` | CLI commands, flags, JSON keys |
| **bold** | UI elements, critical findings |
| `> **⚡ Pro Tip**` | Workflow optimization |
| `> **⚠️ Gotcha**` | Common pitfall |
| `> **🔗 Handoff**` | Chapter dependency |

---

'@

$Preamble | Set-Content -Path $CombinedPath -Encoding UTF8

foreach ($chapter in $Chapters) {
    Write-Host "[+] Adding $chapter..."
    $chapterPath = Join-Path $BookDir $chapter
    $content = Get-Content -Path $chapterPath -Raw
    Add-Content -Path $CombinedPath -Value $content -Encoding UTF8
    Add-Content -Path $CombinedPath -Value "`n`n---`n" -Encoding UTF8
}

$Appendix = @'
# Appendix A: Command Reference

## Complete CLI Command Index

| Command | Chapter | Description |
|---------|---------|-------------|
| `enumerator config` | 1 | Configuration management |
| `enumerator program` | 1 | Program/team management |
| `enumerator auth` | 1 | Auth profiles |
| `enumerator scope` | 1 | Scope rules |
| `enumerator fingerprint` | 1 | Tech fingerprints |
| `enumerator recon passive` | 2 | Passive reconnaissance |
| `enumerator recon active` | 3 | Active reconnaissance |
| `enumerator crawl` | 4 | Web crawling |
| `enumerator js` | 4 | JavaScript analysis |
| `enumerator api` | 4 | API discovery |
| `enumerator clientside` | 6 | Client-side testing |
| `enumerator security` | 5 | Vulnerability scanning |
| `enumerator vuln` | 5 | Specialized vuln scans |
| `enumerator parameters` | 5 | Parameter analysis |
| `enumerator graphql` | 5 | GraphQL security |
| `enumerator validate` | 5 | Finding validation |
| `enumerator browser` | 8 | Browser automation |
| `enumerator tasks` | 13 | Task automation |
| `enumerator distributed` | 13 | Distributed scanning |
| `enumerator monitor` | 13 | Continuous monitoring |
| `enumerator findings` | 12 | Finding management |
| `enumerator reports` | 12 | Report generation |
| `enumerator graph` | 11 | Asset graph/attack paths |
| `enumerator intel` | 11 | Intelligence correlation |
| `enumerator cloud` | 10 | Cloud assessment |
| `enumerator oob` | 10 | Out-of-band testing |
| `enumerator network` | 9 | Network/infrastructure |

---

# Appendix B: Assessment Phase Checklist

## Phase 1: Configuration (Day 1)
- [ ] Database initialized
- [ ] Program created with scope
- [ ] Team members added
- [ ] Auth profiles configured (SSO, API keys, MFA)
- [ ] Scope rules defined (include/exclude)
- [ ] Fingerprints customized
- [ ] Environment variables set
- [ ] Multi-tenant isolation verified

## Phase 2: Passive Recon (Day 1-2)
- [ ] Passive DNS/SSL/CT collected
- [ ] Cloud assets enumerated
- [ ] DNS/WHOIS harvested
- [ ] Targets & applications mapped
- [ ] Certificate analysis complete
- [ ] Infrastructure mapped
- [ ] Passive crawl done
- [ ] API endpoints discovered
- [ ] Graph neighbors explored
- [ ] Baseline diff saved

## Phase 3: Active Recon (Day 2-3)
- [ ] Network discovery complete
- [ ] Port scanning done
- [ ] Service enumeration
- [ ] OS fingerprinting
- [ ] HTTP endpoint mapping
- [ ] Technology detection
- [ ] Asset inventory updated
- [ ] TLS analysis complete

## Phase 4: Web App Mapping (Day 3-4)
- [ ] Authenticated crawl complete
- [ ] JavaScript analysis done
- [ ] API endpoints cataloged
- [ ] Client-side surface mapped:
  - [ ] CSP analyzed
  - [ ] Prototype pollution sinks
  - [ ] DOM XSS sources/sinks
  - [ ] PostMessage handlers
  - [ ] Template injection points
  - [ ] Storage inventoried
  - [ ] Service Workers checked
  - [ ] WASM modules analyzed
  - [ ] Web Workers mapped

## Phase 5: Vulnerability Scanning (Day 3-5)
- [ ] All 35 security checks run
- [ ] Dedicated takeover scan
- [ ] Parameter injection testing
- [ ] GraphQL security tested
- [ ] Validation (3x repeats) complete
- [ ] False positives removed

## Phase 6: Client-Side Testing (Day 4-5)
- [ ] Full clientside scan
- [ ] CSP bypasses verified
- [ ] Prototype pollution exploited
- [ ] DOM XSS confirmed (browser)
- [ ] PostMessage exploits working
- [ ] Template injection PoCs
- [ ] Storage data classified
- [ ] SW/WASM/Workers assessed

## Phase 7: Business Logic (Day 5-7)
- [ ] Workflow bypasses tested
- [ ] Race conditions exploited
- [ ] IDOR/BOLA chains built
- [ ] State manipulation tested
- [ ] Business constraints bypassed
- [ ] Supply chain analyzed
- [ ] API abuse demonstrated
- [ ] Feature misuse shown

## Phase 8: Browser Automation (Day 5-7)
- [ ] Authenticated browser scan
- [ ] SPA routes mapped
- [ ] DOM XSS dynamically confirmed
- [ ] Form fuzzing complete
- [ ] HAR captured & analyzed
- [ ] WebSocket traffic analyzed
- [ ] Screenshots collected
- [ ] Custom scripts run

## Phase 9: Network/Infra (Day 6-8)
- [ ] Host discovery complete
- [ ] Port scanning done
- [ ] Service versions identified
- [ ] OS fingerprinting
- [ ] Vulnerability scan
- [ ] Segmentation analyzed
- [ ] SMB/AD enumerated
- [ ] Kerberoasting done
- [ ] SNMP enumerated
- [ ] Lateral paths mapped

## Phase 10: Cloud/OOB (Day 7-9)
- [ ] AWS/Azure/GCP assessed
- [ ] IAM escalation paths found
- [ ] S3 buckets audited
- [ ] Lambda functions reviewed
- [ ] EKS/K8s security checked
- [ ] OOB server running
- [ ] SSRF/XXE confirmed via OOB
- [ ] Cloud-to-on-prem paths mapped

## Phase 11: Intelligence (Day 8-10)
- [ ] Asset graph built
- [ ] Crown jewels defined
- [ ] Attack paths computed
- [ ] Findings clustered
- [ ] MITRE ATT&CK mapped
- [ ] Risk scores calculated
- [ ] Differential analysis done
- [ ] Executive narrative drafted

## Phase 12: Reporting (Day 9-11)
- [ ] All findings validated
- [ ] Technical report generated
- [ ] Executive summary written
- [ ] Remediation tracker created
- [ ] Evidence package collected
- [ ] Evidence sanitized
- [ ] Presentation slides built
- [ ] Tickets synced (Jira/GitHub)

## Phase 13: Automation (Ongoing)
- [ ] Regression tasks created
- [ ] Scheduled scans configured
- [ ] Distributed workers registered
- [ ] CI/CD gates implemented
- [ ] Monitoring rules active
- [ ] Webhooks configured
- [ ] Team workspaces set up
- [ ] Retest automation ready

---

# Appendix C: Risk Scoring Model

The composite risk score (0-10) combines:

```
Risk = (CVSS × 0.3) + (Exploitability × 0.25) + (Impact × 0.25) + (Blast_Radius × 0.2)
```

| Factor | Range | Description |
|--------|-------|-------------|
| CVSS | 0-10 | Base CVSS 3.1 score |
| Exploitability | 0-1 | 1.0 = trivial, 0.5 = moderate, 0.1 = theoretical |
| Impact | 0-10 | Business impact if exploited |
| Blast Radius | 0-100% | % of environment affected |

### Score Bands

| Score | Rating | SLA |
|-------|--------|-----|
| 9.0-10 | CRITICAL | 24 hours |
| 7.0-8.9 | HIGH | 72 hours |
| 4.0-6.9 | MEDIUM | 30 days |
| 0.1-3.9 | LOW | 90 days |

---

# Appendix D: MITRE ATT&CK Coverage Checklist

Verify coverage across tactics:

- [ ] **Initial Access** (TA0001): Public apps, phishing, supply chain
- [ ] **Execution** (TA0002): Scripting, APIs, containers, serverless
- [ ] **Persistence** (TA0003): Accounts, tokens, serverless, K8s
- [ ] **Privilege Escalation** (TA0004): IAM, AD, kernel, containers
- [ ] **Defense Evasion** (TA0005): Logging, AV, forensic, cloudtrail
- [ ] **Credential Access** (TA0006): Dumping, kerberoasting, metadata
- [ ] **Discovery** (TA0007): Network, cloud, AD, K8s, API
- [ ] **Lateral Movement** (TA0008): SMB, SSH, WinRM, K8s, cloud
- [ ] **Collection** (TA0009): Data, screenshots, logs, secrets
- [ ] **Command & Control** (TA0011): DNS, HTTP, cloud APIs
- [ ] **Exfiltration** (TA0010): OOB, cloud storage, email
- [ ] **Impact** (TA0040): Destruction, encryption, DoS

---

*End of Handbook*
'@

Add-Content -Path $CombinedPath -Value $Appendix -Encoding UTF8

Write-Host "[+] Building DOCX..."
$DocxPath = Join-Path $OutputDir "Enumerator_Pentesters_Handbook.docx"
$RefDoc = Join-Path $BookDir "templates/reference.docx"

$PandocArgs = @(
    $CombinedPath
    "-o", $DocxPath
    "--from", "markdown+emoji"
    "--to", "docx"
    "--toc"
    "--toc-depth=3"
    "--number-sections"
)

if (Test-Path $RefDoc) {
    $PandocArgs += "--reference-doc=$RefDoc"
}

& pandoc @PandocArgs 2>&1 | Select-Object -Last 20

Write-Host "[+] Building PDF (optional)..."
$PdfPath = Join-Path $OutputDir "Enumerator_Pentesters_Handbook.pdf"
$PdfArgs = @(
    $CombinedPath
    "-o", $PdfPath
    "--from", "markdown+emoji"
    "--pdf-engine=weasyprint"
    "--toc"
    "--toc-depth=3"
    "--number-sections"
    "-V", "geometry:margin=1in"
)
& pandoc @PdfArgs 2>&1 | Select-Object -Last 10

Write-Host "[+] Build complete!"
Write-Host "  Output: $DocxPath"
Write-Host "  Output: $PdfPath"
Write-Host ""
Write-Host "Chapter word counts:"
foreach ($chapter in $Chapters) {
    $count = (Get-Content -Path (Join-Path $BookDir $chapter) -Raw).Split(" ", [StringSplitOptions]::RemoveEmptyEntries).Count
    Write-Host "  $chapter - $count words"
}
$total = (Get-Content -Path $CombinedPath -Raw).Split(" ", [StringSplitOptions]::RemoveEmptyEntries).Count
Write-Host "  TOTAL: $total words"