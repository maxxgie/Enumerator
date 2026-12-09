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

> **🔗 Handoff**: Uses program ID `1`, config `scanner/configs/examplecorp.yaml`, API keys from Chapter 1. All output auto-stored in database.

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

> **⚡ Pro Tip**: Run `--discover` on every certificate found. Wildcard certs (`*.examplecorp.com`) reveal full subdomain scope.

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
- `resolves_to` (domain → IP)
- `hosts` (IP → domain)
- `certificate_for` (cert → domain)
- `subdomain_of` (sub → root)
- `cname_to` (alias → target)
- `hosted_on` (domain → cloud provider)
- `uses_technology` (asset → tech)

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

> **🔗 Handoff**: Run this at start of each engagement day to see what changed overnight.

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

> **⚡ Pro Tip**: Run passive recon **daily** during engagement. New subdomains appear in CT logs within hours of cert issuance.

> **⚡ Pro Tip**: Use `--source crt_sh` **without API keys** - it's free and often finds 30-50% of subdomains.

> **⚡ Pro Tip**: Cloud asset enumeration **requires credentials**. Without them, only public bucket discovery works (limited).

> **⚠️ Gotcha**: Passive DNS sources have **rate limits**. Space runs across days or use paid tiers.

> **⚠️ Gotcha**: `intelligence crawl` is **passive only** - no JS execution. For SPA sites, use Chapter 8 browser automation.

> **⚠️ Gotcha**: WHOIS data varies by TLD. Some registrars redact everything (GDPR).

> **⚠️ Gotcha**: Criticality scores are **heuristics**. Manually review high-value targets (admin, payments, auth).

> **🔗 Handoff**: Chapter 3 (Active Recon) uses:
> - Subdomains from passive DNS → port scan targets
> - IPs from infra map → network scan targets
> - Technologies from app inventory → targeted vuln checks
> - URLs from crawl → HTTP endpoint testing
> - All in database, queried by program ID

---

## 2.16 Running Without API Keys

If you **don't have API keys**, this still works:

| Command | Works? | Notes |
|---------|--------|-------|
| `passive-dns --source crt_sh` | ✅ Full | Free, no key |
| `passive-dns --source threatcrowd` | ✅ Full | Free, no key |
| `passive-dns --source dnsdumpster` | ✅ Full | Free, no key |
| `ssl-history` | ✅ Full | Public CT logs |
| `cloud-assets` | ⚠️ Limited | Only public bucket enum |
| `dns` | ✅ Full | Active resolution |
| `whois` | ✅ Full | Public RDAP |
| `crawl` | ✅ Full | No auth needed |
| `apis` | ✅ Full | From crawl data |

**Minimum viable passive recon (zero keys):**
```bash
enumerator intelligence passive-dns --program 1 --root examplecorp.com \
  --source crt_sh --source threatcrowd --source dnsdumpster

enumerator intelligence ssl-history --program 1 --root examplecorp.com

enumerator intelligence dns --program 1 --target examplecorp.com

enumerator intelligence crawl --program 1 --seed https://examplecorp.com
```

Still yields 100-300 subdomains and full infrastructure map.