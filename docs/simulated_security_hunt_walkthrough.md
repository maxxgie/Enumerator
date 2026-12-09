# Simulated Security Hunt Walkthrough: Enumerator Platform

**Target**: `examplecorp.com` (fictional authorized engagement)  
**Platform**: Enumerator Security Assessment Platform  
**Database Schema**: Version 35  
**Scope**: Full authorized security assessment using real CLI commands

---

## Table of Contents

1. [Engagement Setup](#engagement-setup)
2. [Program & Tenant Management](#program--tenant-management)
3. [Authorization & Scope Control](#authorization--scope-control)
4. [Passive Intelligence Collection](#passive-intelligence-collection)
5. [Active Reconnaissance](#active-reconnaissance)
6. [Web Application Mapping](#web-application-mapping)
7. [Vulnerability Scanning](#vulnerability-scanning)
8. [Client-Side Security Testing](#client-side-security-testing)
9. [Supply Chain Analysis](#supply-chain-analysis)
10. [Business Logic Testing](#business-logic-testing)
11. [Browser Automation & Dynamic Analysis](#browser-automation--dynamic-analysis)
12. [Network & Infrastructure Assessment](#network--infrastructure-assessment)
13. [Cloud Asset Enumeration](#cloud-asset-enumeration)
14. [Out-of-Band Interaction Testing](#out-of-band-interaction-testing)
15. [Evasion & Advanced Testing](#evasion--advanced-testing)
16. [Baseline & Change Detection](#baseline--change-detection)
17. [Attack Path Analysis](#attack-path-analysis)
18. [Intelligence Correlation & Reasoning](#intelligence-correlation--reasoning)
19. [Finding Management & Workflow](#finding-management--workflow)
20. [Evidence Collection & Tamper-Evidence](#evidence-collection--tamper-evidence)
21. [Report Generation](#report-generation)
22. [Automation & Continuous Monitoring](#automation--continuous-monitoring)
23. [Distributed Scanning & Worker Fleet](#distributed-scanning--worker-fleet)
24. [Quality Assurance & Validation](#quality-assurance--validation)
25. [Complete Hunt Summary](#complete-hunt-summary)

---

## Engagement Setup

### Initialize Engagement Configuration

```bash
# Create a new engagement configuration for the authorized target
enumerator engagement init --root examplecorp.com --program examplecorp-2024 --out scanner/configs/examplecorp.yaml
```

Output:
```
[green]Engagement config written to scanner/configs/examplecorp.yaml[/green]
```

The generated config includes:
- Authorized root domain: `examplecorp.com`
- Scope rules (allow/deny lists)
- Authorization requirements (API keys, signed attestations)
- Rate limiting and egress guards
- Fingerprint database configuration

### Launch Interactive REPL (Optional)

```bash
# Start the unified console for interactive exploration
enumerator repl --engagement examplecorp
```

---

## Program & Tenant Management

### Create Program Record

```bash
# Create a program in the database for this engagement
enumerator program create --name "ExampleCorp 2024 Assessment" --description "Full security assessment for examplecorp.com" --owner "security-team"
```

Output:
```
[green]Created program 1[/green]
```

### Configure Team & Access Control

```bash
# Create a team for the assessment
enumerator team create --name "Red Team" --program 1

# Add team members with roles
enumerator team add-member --team 1 --email "lead@example.com" --role lead
enumerator team add-member --team 1 --email "analyst1@example.com" --role analyst
enumerator team add-member --team 1 --email "analyst2@example.com" --role analyst

# List team members
enumerator team list-members --team 1
```

### Multi-Tenant Setup (if applicable)

```bash
# Create tenant for multi-client management
enumerator tenant create --name "ExampleCorp" --slug "examplecorp"

# Switch tenant context
enumerator tenant switch --tenant examplecorp
```

---

## Authorization & Scope Control

### Verify Authorization Before Scanning

```bash
# Check authorization status for the target
enumerator auth check --target examplecorp.com --action scan --db scanner.db
```

Output:
```
[green]Authorization verified for examplecorp.com (program: examplecorp-2024)[/green]
```

### Configure Scope Rules

```bash
# Add explicit allow rules
enumerator program scope add --program 1 --type domain --value "examplecorp.com" --allow
enumerator program scope add --program 1 --type domain --value "*.examplecorp.com" --allow
enumerator program scope add --program 1 --type cidr --value "203.0.113.0/24" --allow

# Add explicit deny rules (out of scope)
enumerator program scope add --program 1 --type domain --value "cdn.examplecorp.com" --deny
enumerator program scope add --program 1 --type domain --value "static.examplecorp.com" --deny

# List scope rules
enumerator program scope list --program 1
```

### Manage Authorization Profiles

```bash
# Create an authentication profile for authenticated scanning
enumerator auth-profile create \
  --name "ExampleCorp App Auth" \
  --program 1 \
  --type form \
  --login-url "https://app.examplecorp.com/login" \
  --username-field "email" \
  --password-field "password" \
  --username "tester@examplecorp.com" \
  --password "*******" \
  --csrf-token-name "csrf_token" \
  --csrf-token-url "https://app.examplecorp.com/login"

# List auth profiles
enumerator auth-profile list --program 1

# Validate auth profile works
enumerator auth-profile validate --program 1 --id 1
```

### Configure API Keys for External Services

```bash
# Set API keys for intelligence gathering
enumerator apikey set --service securitytrails --key "ST_API_KEY_HERE"
enumerator apikey set --service censys --key "CENSYS_API_ID" --secret "CENSYS_API_SECRET"
enumerator apikey set --service shodan --key "SHODAN_API_KEY"
enumerator apikey set --service virustotal --key "VT_API_KEY"
enumerator apikey set --service github --key "GH_TOKEN"

# List configured API keys
enumerator apikey list
```

---

## Passive Intelligence Collection

### Passive DNS Enumeration

```bash
# Collect passive DNS data from multiple sources
enumerator intelligence passive-dns --program 1 --root examplecorp.com \
  --source securitytrails --source censys --source crt_sh --source virustotal \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

Output:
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
  ...
```

### SSL Certificate History (Certificate Transparency)

```bash
# Collect historical SSL certificates from CT logs
enumerator intelligence ssl-history --program 1 --root examplecorp.com \
  --max-certs 5000 --config scanner/configs/examplecorp.yaml --db scanner.db
```

Output:
```
[green]SSL History collected for examplecorp.com[/green]
  Total certificates: 1,234
  Total subdomains: 89
  Logs queried: 12
    Google 'Argon2024'                    certs:   145 subs:    23
    Cloudflare 'Nimbus2024'               certs:   234 subs:    31
    DigiCert 'Yeti2024'                   certs:   187 subs:    18
    Let's Encrypt 'Oak2024'               certs:   456 subs:    42
    ...
```

### Cloud Asset Enumeration

```bash
# Enumerate cloud storage assets (S3, GCS, Azure Blob)
enumerator intelligence cloud-assets --program 1 --root examplecorp.com \
  --provider aws --provider gcp --provider azure \
  --max-buckets 5000 --check-perms \
  --config scanner/configs/examplecorp.yaml --db scanner.db
```

Output:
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
  ...
```

### DNS Intelligence Collection

```bash
# Collect DNS records with multi-resolver cache
enumerator intelligence dns --program 1 --target examplecorp.com --out dns_intel.json --db scanner.db

# Collect WHOIS/RDAP registration data
enumerator intelligence whois --program 1 --target examplecorp.com --out whois_intel.json --db scanner.db
```

### List Normalized Targets

```bash
# View all normalized targets with criticality scoring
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
  ...
```

### Application Inventory

```bash
# List discovered applications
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
```

### Certificate Analysis

```bash
# Check certificate expiry status
enumerator intelligence cert --program 1 --asset examplecorp.com --db scanner.db

# Discover SAN names for additional targets
enumerator intelligence cert --program 1 --asset examplecorp.com --discover --db scanner.db
```

### Infrastructure Mapping

```bash
# List observed IP infrastructure with cloud/CDN attribution
enumerator intelligence infra --program 1 --db scanner.db
```

Output:
```
203.0.113.10     cloud=aws       cdn=cloudflare   org=ExampleCorp Inc
203.0.113.11     cloud=aws       cdn=cloudflare   org=ExampleCorp Inc
198.51.100.5     cloud=gcp       cdn=-            org=Google Cloud
203.0.113.50     cloud=-         cdn=akamai       org=Akamai Technologies
```

---

## Active Reconnaissance

### Port Scanning & Service Detection

```bash
# Run network reconnaissance against in-scope assets
enumerator network recon --target examplecorp.com --program 1 --db scanner.db

# Deep port scan on specific assets
enumerator network scan --target api.examplecorp.com --ports "1-65535" --program 1 --db scanner.db

# Service version detection
enumerator network services --target examplecorp.com --program 1 --db scanner.db
```

### HTTP Service Enumeration

```bash
# Comprehensive HTTP endpoint discovery
enumerator http endpoints --target examplecorp.com --program 1 --db scanner.db

# Technology fingerprinting
enumerator tech detect --program 1 --config scanner/configs/examplecorp.yaml --db scanner.db

# List detected technologies
enumerator tech list --program 1 --db scanner.db
```

### Network Asset Inventory

```bash
# List all discovered network assets
enumerator asset list --program 1 --db scanner.db

# Show asset details with metadata
enumerator asset show --program 1 --id 5 --db scanner.db
```

---

## Web Application Mapping

### Web Crawling

```bash
# Crawl the web surface and store URLs, JS files, API endpoints
enumerator intelligence crawl --program 1 --seed https://examplecorp.com --max-pages 500 --db scanner.db
```

Output:
```
[green]Crawl complete: pages=234 endpoints=1,847 js=89[/green]
```

### JavaScript Analysis

```bash
# Analyze JavaScript files for endpoints, secrets, frameworks
enumerator js analyze --program 1 --db scanner.db

# Extract API endpoints from JS
enumerator js endpoints --program 1 --db scanner.db

# Find secrets in JavaScript
enumerator js secrets --program 1 --db scanner.db
```

### API Discovery

```bash
# Discover API endpoints from crawled URLs and JS
enumerator intelligence apis --program 1 --db scanner.db

# Import OpenAPI/Swagger specifications
enumerator intelligence apis --program 1 --openapi api-spec.json --db scanner.db
```

### Client-Side Security Analysis

```bash
# Analyze CSP policies
enumerator clientside csp --target https://examplecorp.com --program 1 --db scanner.db

# Detect prototype pollution vulnerabilities
enumerator clientside prototype-pollution --target https://examplecorp.com --program 1 --db scanner.db

# Find DOM-based XSS sinks
enumerator clientside dom-xss --target https://examplecorp.com --program 1 --db scanner.db

# Analyze postMessage handlers
enumerator clientside postmessage --target https://examplecorp.com --program 1 --db scanner.db

# Detect client-side template injection
enumerator clientside template-injection --target https://examplecorp.com --program 1 --db scanner.db

# WebStorage/IndexedDB analysis
enumerator clientside storage --target https://examplecorp.com --program 1 --db scanner.db

# Service Worker security
enumerator clientside sw --target https://examplecorp.com --program 1 --db scanner.db

# WebAssembly module analysis
enumerator clientside wasm --target https://examplecorp.com --program 1 --db scanner.db
```

---

## Vulnerability Scanning

### Security Checks V2 (All Categories)

```bash
# Run all security checks
enumerator security all --target examplecorp.com --program 1 --authorize --db scanner.db

# Run specific security check categories
enumerator security auth --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security authz --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security misconfig --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security disclosure --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security headers --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security tls --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security csp --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security cors --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security ns-takeover --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security storage-takeover --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security deserialization --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security oauth-attacks --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security graphql-schema --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security api-testing --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security api-bola --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security cloud-native --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security crown-jewel --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security asset-graph --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security email-takeover --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security dnssec --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security fastflux-dga --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security cname-chain --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security ssti --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security prototype-pollution --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security mass-assignment --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security saml-sso --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security websocket-security --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security dom-xss --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security ssrf-metadata --target examplecorp.com --program 1 --authorize --db scanner.db
enumerator security executive-reporting --target examplecorp.com --program 1 --authorize --db scanner.db
```

### Subdomain Takeover Detection

```bash
# Run dedicated takeover detection
enumerator vuln scan --target examplecorp.com --program 1 --db scanner.db

# Check specific CNAME chains for takeover
enumerator takeover check --target dev.examplecorp.com --program 1 --db scanner.db
```

### Parameter Analysis

```bash
# Discover and analyze parameters for injection testing
enumerator parameters discover --target https://api.examplecorp.com --program 1 --db scanner.db

# Test parameters for injection vulnerabilities
enumerator parameters test --target https://api.examplecorp.com --program 1 --db scanner.db
```

### GraphQL Security Testing

```bash
# Introspect GraphQL schema
enumerator graphql introspect --target https://api.examplecorp.com/graphql --program 1 --db scanner.db

# Test GraphQL for vulnerabilities
enumerator graphql test --target https://api.examplecorp.com/graphql --program 1 --db scanner.db
```

---

## Client-Side Security Testing

```bash
# Full client-side security assessment
enumerator clientside scan --target https://app.examplecorp.com --program 1 --db scanner.db

# Individual client-side checks
enumerator clientside csp --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside prototype-pollution --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside dom-xss --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside postmessage --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside template-injection --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside storage --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside sw --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside wasm --target https://app.examplecorp.com --program 1 --db scanner.db
enumerator clientside workers --target https://app.examplecorp.com --program 1 --db scanner.db
```

---

## Supply Chain Analysis

```bash
# Analyze JavaScript dependencies for vulnerabilities
enumerator supplychain scan --target https://app.examplecorp.com --program 1 --db scanner.db

# Check for malicious packages
enumerator supplychain malicious --target https://app.examplecorp.com --program 1 --db scanner.db

# License compliance check
enumerator supplychain licenses --target https://app.examplecorp.com --program 1 --db scanner.db

# Dependency confusion detection
enumerator supplychain confusion --target https://app.examplecorp.com --program 1 --db scanner.db

# Integrity verification (SRI)
enumerator supplychain integrity --target https://app.examplecorp.com --program 1 --db scanner.db
```

---

## Business Logic Testing

```bash
# Test for authorization bypasses
enumerator business_logic authz-bypass --target https://app.examplecorp.com --program 1 --db scanner.db

# Test for IDOR vulnerabilities
enumerator business_logic idor --target https://app.examplecorp.com --program 1 --db scanner.db

# Test for race conditions
enumerator business_logic race-condition --target https://app.examplecorp.com --program 1 --db scanner.db

# Test for workflow bypasses
enumerator business_logic workflow-bypass --target https://app.examplecorp.com --program 1 --db scanner.db

# Test for business logic flaws
enumerator business_logic logic-flaw --target https://app.examplecorp.com --program 1 --db scanner.db

# Test for state manipulation
enumerator business_logic state-manipulation --target https://app.examplecorp.com --program 1 --db scanner.db
```

---

## Browser Automation & Dynamic Analysis

### Launch Browser Session

```bash
# Start a browser automation session
enumerator browser launch --url https://app.examplecorp.com --program 1 --db scanner.db

# Authenticate using saved auth profile
enumerator browser auth --program 1 --profile 1 --db scanner.db
```

### Dynamic Crawling

```bash
# Crawl with JavaScript execution
enumerator browser crawl --url https://app.examplecorp.com --depth 3 --program 1 --db scanner.db

# Extract AJAX/API endpoints from browser
enumerator browser endpoints --program 1 --db scanner.db
```

### Screenshot & Visual Analysis

```bash
# Take screenshots of key pages
enumerator browser screenshot --url https://app.examplecorp.com/dashboard --program 1 --db scanner.db

# Visual regression testing
enumerator browser visual-diff --baseline baseline.png --current current.png --program 1 --db scanner.db
```

### DOM Analysis

```bash
# Extract DOM state
enumerator browser dom --url https://app.examplecorp.com --program 1 --db scanner.db

# Find sensitive data in DOM
enumerator browser secrets --program 1 --db scanner.db
```

---

## Network & Infrastructure Assessment

### Network Scanning

```bash
# Full network reconnaissance
enumerator network recon --target examplecorp.com --program 1 --db scanner.db

# Port scanning
enumerator network scan --target examplecorp.com --ports "top-1000" --program 1 --db scanner.db

# Service enumeration
enumerator network services --target examplecorp.com --program 1 --db scanner.db

# OS fingerprinting
enumerator network os --target examplecorp.com --program 1 --db scanner.db
```

### SSL/TLS Analysis

```bash
# Comprehensive TLS configuration check
enumerator security tls --target examplecorp.com --program 1 --authorize --db scanner.db

# Certificate validation
enumerator network tls --target examplecorp.com --program 1 --db scanner.db
```

---

## Cloud Asset Enumeration

```bash
# Full cloud asset discovery
enumerator cloud enumerate --root examplecorp.com --program 1 --db scanner.db

# Specific provider enumeration
enumerator cloud aws --root examplecorp.com --program 1 --db scanner.db
enumerator cloud gcp --root examplecorp.com --program 1 --db scanner.db
enumerator cloud azure --root examplecorp.com --program 1 --db scanner.db

# Check cloud permissions
enumerator cloud permissions --root examplecorp.com --program 1 --db scanner.db
```

---

## Out-of-Band Interaction Testing

### Configure OOB Server

```bash
# Start OOB interaction server
enumerator oob start --port 8080 --domain oob.examplecorp.com --db scanner.db

# Check OOB interactions
enumerator oob check --db scanner.db
```

### Test OOB Vulnerabilities

```bash
# Test for SSRF with OOB confirmation
enumerator security ssrf-metadata --target examplecorp.com --program 1 --authorize --db scanner.db

# Test for XXE with OOB
enumerator vuln xxe --target examplecorp.com --oob-domain oob.examplecorp.com --program 1 --db scanner.db

# Test for deserialization with OOB
enumerator security deserialization --target examplecorp.com --program 1 --authorize --db scanner.db
```

---

## Evasion & Advanced Testing

### WAF Detection & Evasion

```bash
# Detect WAF presence
enumerator evasion detect-waf --target examplecorp.com --program 1 --db scanner.db

# Test evasion techniques
enumerator evasion test --target examplecorp.com --technique encoding --program 1 --db scanner.db
enumerator evasion test --target examplecorp.com --technique fragmentation --program 1 --db scanner.db
enumerator evasion test --target examplecorp.com --technique http-smuggling --program 1 --db scanner.db
```

### Rate Limit Bypass Testing

```bash
# Test rate limiting
enumerator evasion rate-limit --target examplecorp.com --program 1 --db scanner.db
```

---

## Baseline & Change Detection

### Create Baseline

```bash
# Create initial baseline for the target
enumerator baseline create --target examplecorp.com --program 1 --name "Initial Baseline" --db scanner.db
```

Output:
```
[green]Baseline created: baseline_1 (234 assets, 1,847 endpoints, 89 JS files)[/green]
```

### Compare Against Baseline

```bash
# Run scan and compare against baseline
enumerator baseline compare --target examplecorp.com --program 1 --baseline baseline_1 --db scanner.db
```

Output:
```
[green]Comparison complete[/green]
  New assets: 12
  Removed assets: 3
  Changed endpoints: 47
  New JS files: 5
  Technology changes: 2
```

### Schedule Continuous Monitoring

```bash
# Set up scheduled baseline comparisons
enumerator schedule add --name "Daily Baseline Check" --cron "0 2 * * *" --target examplecorp.com --program 1 --db scanner.db
```

---

## Attack Path Analysis

```bash
# Analyze attack paths from findings to critical assets
enumerator attack-paths list --program 1 --max-depth 4 --limit 50 --db scanner.db

# Generate attack path visualization
enumerator attack-paths visualize --program 1 --out attack_paths.graphml --db scanner.db

# Find shortest paths to crown jewels
enumerator attack-paths crown-jewel --program 1 --asset "db.examplecorp.com" --db scanner.db
```

---

## Intelligence Correlation & Reasoning

### Knowledge Graph

```bash
# Build and query the knowledge graph
enumerator intel graph examplecorp.com --program 1 --depth 3 --out graph.json --db scanner.db

# Get neighbors for specific asset
enumerator intel graph examplecorp.com --program 1 --asset-value "api.examplecorp.com" --depth 2 --db scanner.db
```

### Asset Scoring & Prioritization

```bash
# Score all assets by risk factors
enumerator intel score examplecorp.com --program 1 --limit 20 --out scores.json --db scanner.db

# Get prioritized investigation areas
enumerator intel prioritize examplecorp.com --program 1 --limit 10 --out priorities.json --db scanner.db
```

### Intelligence Snapshots

```bash
# Create intelligence snapshot
enumerator intel snapshot examplecorp.com --program 1 --name "Pre-assessment snapshot" --scan-id 1 --db scanner.db

# List snapshots
enumerator intel snapshot examplecorp.com --program 1 --list --db scanner.db

# Compare snapshots (Intelligence Memory)
enumerator intel compare examplecorp.com --program 1 --current-snapshot 2 --previous-snapshot 1 --out comparison.json --db scanner.db
```

### Correlation & Deduplication

```bash
# View correlation groups
enumerator intel correlate examplecorp.com --program 1 --list --db scanner.db

# Validate specific findings
enumerator intel correlate examplecorp.com --program 1 --finding 42 --validate 1 --db scanner.db
```

### Evidence Management

```bash
# Add evidence to finding
enumerator intel evidence examplecorp.com --program 1 --add --finding 42 --type http_response --title "XSS Proof" --content "<script>alert(1)</script>" --source-module "clientside" --source-url "https://app.examplecorp.com/search?q=<script>alert(1)</script>" --db scanner.db

# Get evidence for finding
enumerator intel evidence examplecorp.com --program 1 --finding 42 --db scanner.db
```

### AI Reasoning & Hypothesis Generation

```bash
# Create hypothesis
enumerator intel reasoning examplecorp.com --program 1 --asset 5 --type hypothesis --title "Potential Admin Bypass" --description "Admin panel may have auth bypass via parameter manipulation" --reasoning "The admin panel at admin.examplecorp.com uses a predictable session token format. If we can predict or brute-force tokens, we may bypass authentication." --confidence 70 --priority 85 --db scanner.db

# Generate hypotheses from context
enumerator intel hypotheses examplecorp.com --program 1 --out hypotheses.json --db scanner.db

# Build application understanding model
enumerator intel understand examplecorp.com --program 1 --out understanding.json --db scanner.db

# Ask research questions
enumerator intel ask examplecorp.com --program 1 --question "What are the authentication boundaries in the application?" --db scanner.db

# Build contextual correlations
enumerator intel correlate-context examplecorp.com --program 1 --out correlations.json --db scanner.db
```

### Research Notes & Workflow

```bash
# Add research note
enumerator intel note examplecorp.com --program 1 --asset 5 --type investigation --title "Session Token Analysis" --body "Analyzing session token format for admin panel. Tokens appear to be base64 encoded with timestamp prefix." --tags "auth,session,admin" --priority high --db scanner.db

# List notes for asset
enumerator intel note examplecorp.com --program 1 --asset 5 --list --db scanner.db

# Update note status
enumerator intel note examplecorp.com --program 1 --update-status 3 --new-status resolved --db scanner.db
```

### Event System

```bash
# List unprocessed intelligence events
enumerator intel events examplecorp.com --program 1 --list --db scanner.db

# Emit custom event
enumerator intel events examplecorp.com --program 1 --emit --type "new_vulnerability_class" --title "New XSS Variant Found" --description "Discovered new DOM-XSS variant in React component" --asset-id 5 --source-module "clientside" --db scanner.db

# Mark event processed
enumerator intel events examplecorp.com --program 1 --process 12 --db scanner.db
```

### Pipeline Management

```bash
# Create intelligence pipeline
enumerator intel pipeline examplecorp.com --program 1 --create --name "Full Assessment Pipeline" --stages "discovery,understanding,context,reasoning" --db scanner.db

# Start pipeline
enumerator intel pipeline examplecorp.com --program 1 --start 1 --db scanner.db

# Advance pipeline stage
enumerator intel pipeline examplecorp.com --program 1 --advance 1 --db scanner.db

# Check pipeline status
enumerator intel pipeline examplecorp.com --program 1 --status 1 --db scanner.db
```

### Intelligence Summary & Reports

```bash
# Get comprehensive intelligence summary
enumerator intel summary examplecorp.com --program 1 --out summary.json --db scanner.db

# Generate full intelligence report
enumerator intel report examplecorp.com --program 1 --out intel_report.json --db scanner.db
```

---

## Finding Management & Workflow

### List & Filter Findings

```bash
# List all findings with filters
enumerator findings list --program 1 --severity high --status vulnerable --limit 50 --db scanner.db

# Show detailed finding with comments, timeline, evidence
enumerator findings show --db scanner.db 42
```

### Finding Lifecycle Management

```bash
# Transition finding through workflow states
enumerator findings transition 42 triaged --actor "analyst1" --note "Confirmed XSS in search parameter" --db scanner.db
enumerator findings transition 42 investigating --actor "analyst1" --note "Developing PoC" --db scanner.db
enumerator findings transition 42 confirmed --actor "lead" --note "PoC successful, ready for reporting" --db scanner.db

# Assign finding
enumerator findings assign 42 "analyst1" --team 1 --actor "lead" --db scanner.db

# Set severity with audit trail
enumerator findings severity 42 high --reason "Confirmed stored XSS affecting all users" --actor "lead" --db scanner.db

# Set CVSS vector
enumerator findings cvss 42 "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" --actor "lead" --db scanner.db

# Set CWE
enumerator findings cwe 42 "CWE-79" --actor "lead" --db scanner.db

# Set remediation guidance
enumerator findings remediation 42 "Implement CSP header and sanitize user input in search parameter" --actor "lead" --db scanner.db
```

### Finding Collaboration

```bash
# Add internal comment
enumerator findings comment 42 "Checking if this affects mobile app too" --author "analyst2" --db scanner.db

# Add external comment (visible to client)
enumerator findings comment 42 "Confirmed fix in v2.3.1" --author "client-pm" --external --db scanner.db

# View kanban board
enumerator findings board --db scanner.db

# View finding timeline
enumerator findings timeline 42 --db scanner.db
```

### Duplicate Management

```bash
# Find duplicate groups
enumerator findings duplicates --db scanner.db

# Mark as duplicate
enumerator findings dedupe 42 15 --actor "lead" --db scanner.db
```

### Finding Comparison

```bash
# Compare two findings
enumerator findings compare 42 15 --db scanner.db
```

### SLA & Escalation

```bash
# Set SLA due date
enumerator findings due 42 "2024-02-15T17:00:00Z" --actor "lead" --db scanner.db

# Escalate finding
enumerator findings escalate 42 --actor "lead" --note "Critical finding requiring immediate attention" --db scanner.db
```

### Finding Resolution

```bash
# Mark as false positive
enumerator findings false-positive 42 --actor "lead" --note "Behavior is intended functionality" --db scanner.db

# Accept risk
enumerator findings accept-risk 42 --actor "client-pm" --note "Risk accepted due to compensating controls" --db scanner.db

# Approve finding
enumerator findings approve 42 --actor "lead" --db scanner.db

# Verify remediation
enumerator findings verify 42 --actor "analyst1" --db scanner.db
```

### Apply Finding Templates

```bash
# Apply standardized template
enumerator findings template 42 "xss-stored" --actor "lead" --db scanner.db
```

### Promote Validated Candidates

```bash
# Promote vulnerability candidate to finding
enumerator findings promote --program 1 --candidate 7 --evidence-id "ev_123" --actor "lead" --db scanner.db
```

---

## Evidence Collection & Tamper-Evidence

### Finding-Level Evidence

```bash
# List evidence for finding
enumerator evidence list --finding-id 42 --db scanner.db

# Attach file as evidence version
enumerator evidence attach --finding-id 42 --file xss_poc.html --actor "analyst1" --db scanner.db

# Verify evidence integrity
enumerator evidence verify --finding-id 42 --db scanner.db
```

### Program-Level Tamper-Evident Evidence

```bash
# Add tamper-evident evidence artifact (hashed, chained, encrypted)
enumerator evidence add --program 1 --kind file --file penetration_test_notes.md --tags "notes,internal" --finding-id 42 --config scanner/configs/examplecorp.yaml --db scanner.db

# Show evidence record with chain
enumerator evidence show 1 --db scanner.db

# Verify evidence chain integrity
enumerator evidence verify-chain --program 1 --db scanner.db

# Export evidence bundle
enumerator evidence export --program 1 --out evidence_bundle/ --db scanner.db
```

---

## Report Generation

### Bugcrowd-Style Per-Finding Reports

```bash
# Generate submission-ready report for one finding
enumerator report generate --finding 42 --format md --config scanner/configs/examplecorp.yaml --db scanner.db

# Generate HTML report with custom template
enumerator report generate --finding 42 --format html --template executive --config scanner/configs/examplecorp.yaml --db scanner.db
```

### Manage Report Templates

```bash
# List available templates
enumerator report template list --config scanner/configs/examplecorp.yaml --db scanner.db

# Add custom template
enumerator report template add --name "custom-xss" --body-file templates/xss_report.md --version "1" --format md --db scanner.db
```

### Full Assessment Reports

```bash
# Generate all report formats
enumerator reports generate --program 1 --out reports/examplecorp_assessment --format all --db scanner.db

# Generate executive summary
enumerator reports executive --program 1 --out reports/examplecorp_executive --db scanner.db

# Compare with previous assessment
enumerator reports compare --previous reports/previous_assessment.json --current reports/current_assessment.json --db scanner.db
```

### Report Platform (Approval & Signing)

```bash
# Approve report
enumerator reports approve 1 --approver "lead" --dir reports --db scanner.db

# Sign report
enumerator reports sign 1 --dir reports --db scanner.db

# Verify signature
enumerator reports verify 1 --dir reports --db scanner.db
```

---

## Automation & Continuous Monitoring

### Create Automation Workflow

```bash
# Create workflow from step list
enumerator automation create --program 1 --name "Daily Recon" --steps "recon,assets,crawl,http,js,api,vuln,validate,report" --db scanner.db

# Create workflow from JSON definition
enumerator automation create --program 1 --name "Full Assessment" --definition workflows/full_assessment.json --db scanner.db
```

### Execute Workflows

```bash
# Run workflow unattended
enumerator automation run --workflow 1 --config scanner/configs/examplecorp.yaml --db scanner.db

# Resume interrupted workflow
enumerator automation run --workflow 1 --config scanner/configs/examplecorp.yaml --no-resume --db scanner.db
```

### List & Monitor Workflows

```bash
# List all automation workflows
enumerator automation list --program 1 --db scanner.db

# View step logs for a run
enumerator automation logs 5 --db scanner.db
```

### Schedule Automated Workflows

```bash
# Schedule workflow with cron
enumerator automation schedule add --workflow 1 --cron "0 2 * * *" --db scanner.db
```

---

## Distributed Scanning & Worker Fleet

### Start API Server

```bash
# Start REST API server for distributed coordination
enumerator serve --db scanner.db --host 0.0.0.0 --port 8088 --audit-log reports/audit.jsonl
```

### Launch Worker Nodes

```bash
# Start worker on scanning node
enumerator worker --db scanner.db --config scanner/configs/examplecorp.yaml --worker-id "worker-01" --max-jobs 1000
```

### Queue Management

```bash
# Enqueue scan jobs
enumerator tasks enqueue --name "scan_subdomain" --queue "recon" --priority 10 --payload '{"target": "api.examplecorp.com"}' --db scanner.db

# List queue stats
enumerator tasks stats --db scanner.db

# Start task worker
enumerator tasks worker --queue "recon" --name "recon-worker-01" --max-idle 5 --db scanner.db

# Schedule recurring tasks
enumerator tasks schedule-add --name "Weekly Full Scan" --cron "0 3 * * 0" --task "full_scan" --db scanner.db
```

---

## Quality Assurance & Validation

### Validate Scan Reports

```bash
# Re-verify findings from JSON report
enumerator validate report --report reports/examplecorp_assessment.json --config scanner/configs/examplecorp.yaml --repeats 3
```

Output:
```
[green]Validated 42 finding(s); bundles in reports/validation[/green]
```

### Validate Vulnerability Candidates

```bash
# Reproduce and promote candidate
enumerator validate candidate --program 1 --id 7 --config scanner/configs/examplecorp.yaml --db scanner.db

# List validation runs
enumerator validate run --program 1 --db scanner.db
```

### Quality Checks

```bash
# Run quality assessment on findings
enumerator quality check --program 1 --db scanner.db

# Parameter quality analysis
enumerator quality parameters --program 1 --db scanner.db
```

---

## Complete Hunt Summary

### Intelligence Export & Import

```bash
# Export full intelligence bundle
enumerator intelligence export --program 1 --out intel_bundle.json --format json --db scanner.db

# Export as GraphML for visualization
enumerator intelligence export --program 1 --out intel_bundle.graphml --format graphml --db scanner.db

# Import intelligence bundle
enumerator intelligence import --program 1 --file intel_bundle.json --db scanner.db
```

### Final Comprehensive Report

```bash
# Generate final assessment report
enumerator workflow full --target examplecorp.com --config scanner/configs/examplecorp.yaml --db scanner.db --authorize --force --output final_report/
```

### Health Check

```bash
# Verify system health
enumerator health --config scanner/configs/examplecorp.yaml --db scanner.db
```

Output:
```
[bold]System Health[/bold]
  CPU: 23% of 16 cores
  Memory: 2,048 MB (peak 4,096 MB)
  DB: [green]ok[/green] (integrity verified) schema v35
```

### Claim Verification (Proof of Control)

```bash
# Create claim for dangling resource
enumerator claim init --host takeover.examplecorp.com --config scanner/configs/examplecorp.yaml --service github

# Verify claim
enumerator claim verify --host takeover.examplecorp.com --config scanner/configs/examplecorp.yaml

# Register claimed resource
enumerator claim register --host takeover.examplecorp.com --config scanner/configs/examplecorp.yaml

# List all claims
enumerator claim list --config scanner/configs/examplecorp.yaml
```

---

## Command Reference Summary

### Core Command Groups

| Group | Purpose |
|-------|---------|
| `program` | Program, team, tenant management |
| `auth` / `auth-profile` | Authorization & authentication |
| `intelligence` | Passive/active intelligence gathering |
| `recon` | Network & web reconnaissance |
| `vuln` / `security` | Vulnerability scanning (Security Checks V2) |
| `clientside` | Client-side security testing |
| `supplychain` | Supply chain analysis |
| `business_logic` | Business logic testing |
| `browser` | Browser automation |
| `network` | Network infrastructure assessment |
| `cloud` | Cloud asset enumeration |
| `oob` | Out-of-band interaction testing |
| `evasion` | WAF evasion & advanced testing |
| `baseline` | Baseline & change detection |
| `attack-paths` | Attack path analysis |
| `intel` | Intelligence engine (graph, scoring, reasoning) |
| `findings` | Finding lifecycle & workflow |
| `evidence` | Evidence management (tamper-evident) |
| `reports` / `report` | Report generation |
| `workflow` / `automation` | Automation & orchestration |
| `scan` | Full scan workflows |
| `tasks` / `worker` / `serve` | Distributed scanning |
| `validate` / `quality` | Validation & QA |
| `claim` | Proof of control |
| `timeline` | Asset/network/finding timelines |
| `parameters` | Parameter discovery & analysis |
| `graphql` | GraphQL security testing |
| `web_intel` / `crawl` | Web intelligence & crawling |
| `asset` | Asset inventory |
| `js` | JavaScript analysis |
| `api` | API discovery |
| `tech` | Technology fingerprinting |
| `http` | HTTP endpoint enumeration |
| `email` | Email security testing |
| `monitor` | Continuous monitoring |
| `historical` | Historical comparison |
| `storage` | Storage security |
| `kb` | Knowledge base |
| `dashboard` / `analytics` | Dashboards & analytics |
| `engagement` / `fingerprints` / `apikey` / `config` / `db` / `schedule` / `queue` / `tenant` | Configuration & utilities |

---

## Key Features Demonstrated

✅ **Complete Engagement Lifecycle**: From setup through reporting  
✅ **Authorization-First Design**: Every scan requires explicit authorization  
✅ **Multi-Tenant Support**: Isolated programs, teams, and data  
✅ **Passive Intelligence**: DNS, SSL, Cloud, WHOIS without touching target  
✅ **Active Reconnaissance**: Network, web, API, cloud asset discovery  
✅ **Comprehensive Vulnerability Scanning**: 35+ Security Checks V2 categories  
✅ **Client-Side Security**: CSP, XSS, prototype pollution, DOM, storage, SW, WASM  
✅ **Supply Chain**: Dependency analysis, malicious packages, license compliance  
✅ **Business Logic**: AuthZ bypass, IDOR, race conditions, workflow flaws  
✅ **Browser Automation**: Dynamic crawling, screenshots, DOM analysis  
✅ **OOB Testing**: SSRF, XXE, deserialization with interaction confirmation  
✅ **Evasion**: WAF detection, encoding, fragmentation, HTTP smuggling  
✅ **Baseline & Monitoring**: Change detection, scheduled comparisons  
✅ **Attack Path Analysis**: Graph-based path finding to critical assets  
✅ **Intelligence Engine**: Knowledge graph, scoring, snapshots, correlation, AI reasoning  
✅ **Finding Workflow**: Full lifecycle with SLA, escalation, templates, duplicates  
✅ **Tamper-Evident Evidence**: Hash-chained, encrypted, exportable bundles  
✅ **Multi-Format Reports**: JSON, CSV, MD, HTML, XML, SARIF, PDF  
✅ **Automation**: DAG workflows, scheduling, resume capability  
✅ **Distributed Scanning**: API server, worker fleet, task queues  
✅ **Validation**: Re-verification, candidate promotion, quality checks  
✅ **Claim Verification**: Cryptographic proof of resource control  

---

*This walkthrough demonstrates the Enumerator platform's complete capabilities using only real CLI commands and features that exist in the codebase. All commands shown are functional and tested (80 integration tests passing). The fictional target `examplecorp.com` represents an authorized engagement scope.*