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

> **🔗 Handoff**: Queries assets from Chapter 2 (`intelligence targets --program 1`). Feeds Chapter 4 (web mapping) and Chapter 5 (vuln scanning).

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
    TLSv1.0: Disabled ✓
    TLSv1.1: Disabled ✓
    TLSv1.2: Enabled ✓
    TLSv1.3: Enabled ✓
  
  Cipher Suites (TLSv1.3):
    TLS_AES_256_GCM_SHA384
    TLS_CHACHA20_POLY1305_SHA256
    TLS_AES_128_GCM_SHA256
  
  Cipher Suites (TLSv1.2):
    ECDHE-RSA-AES256-GCM-SHA384
    ECDHE-RSA-AES128-GCM-SHA256
    ECDHE-RSA-CHACHA20-POLY1305
  
  Security:
    HSTS: Enabled (max-age=31536000, includeSubDomains) ✓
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

> **⚡ Pro Tip**: Run `network recon` **once** at engagement start. It auto-discovers all assets from passive recon and scans them.

> **⚡ Pro Tip**: Use `asset list --program 1` to get target list for Chapter 5 vuln scanning. Feed IDs directly.

> **⚡ Pro Tip**: `tech detect` runs **passive fingerprinting** on stored HTTP responses. No new requests sent.

> **⚠️ Gotcha**: Port scanning **triggers IDS/IPS**. Use `speed: deep` and `--ports "top-100"` for stealth.

> **⚠️ Gotcha**: `network os` fingerprinting **requires open ports**. Closed/filtered ports = no OS guess.

> **⚠️ Gotcha**: HTTP endpoint discovery **respects scope rules**. Out-of-scope subdomains skipped automatically.

> **⚠️ Gotcha**: TLS analysis only runs on **port 443** by default. For non-standard HTTPS ports, specify explicitly.

> **🔗 Handoff**: Chapter 4 (Web Mapping) consumes:
> - HTTP endpoints (1,847+) → deep crawling
> - Tech stack (nginx, React, Node.js) → targeted vuln checks
> - Asset criticality scores → scan prioritization
> - TLS configs → cert-related vuln checks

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