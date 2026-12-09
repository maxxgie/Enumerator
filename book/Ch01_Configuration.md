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

> **⚡ Pro Tip**: Keys stored in `~/.config/enumerator/apikeys.yaml` - survives config changes.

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

> **⚡ Pro Tip**: Use per-engagement configs (`scanner/configs/client.yaml`) not the global config. Keeps scopes, auth, and API keys isolated.

> **⚡ Pro Tip**: Set `SCANNER_CONFIG` and `SCANNER_DB` in your shell profile. Saves 10+ flags per command.

> **⚠️ Gotcha**: `require_authorization: true` (default) blocks ALL scans without `--authorize` flag or valid attestation. For testing, set `false` in config.

> **⚠️ Gotcha**: Scope rules are **evaluated in order** - first match wins. Put specific allows before wildcard allows.

> **⚠️ Gotcha**: Auth profiles store credentials **in database**. Rotate after engagement: `auth-profile update --password "new"`

> **⚠️ Gotcha**: API keys in config file = committed to git. Use `apikey set` CLI instead (stores in `~/.config/enumerator/`).

> **🔗 Handoff**: Chapter 2 uses the program ID, scope rules, and API keys configured here. The `examplecorp.yaml` and program `1` are referenced throughout.

---

## 1.14 Integration with Next Phase

**Chapter 2 (Passive Recon) consumes:**
- Program ID (`1`) for data storage
- Scope allow rules (root domain `examplecorp.com`)
- API keys (SecurityTrails, Censys, etc. for passive DNS/SSL)
- Config file path (`scanner/configs/examplecorp.yaml`)

**Artifacts produced in Chapter 2:**
- Subdomains → stored as assets in database
- SSL certificates → certificate transparency data
- Cloud assets → S3/GCS/Azure buckets
- Infrastructure map → IPs, CDNs, cloud providers

**All fed automatically into database** - Chapter 3 queries them directly.