# Chapter 11: Intelligence Correlation & Attack Paths

## Phase Overview

- **When**: Day 8-10 - After all technical testing complete (Chapters 2-10)
- **Prerequisites**: All findings in database, asset graph populated
- **Time**: 4-8 hours (analysis + visualization)
- **Deliverables**:
  - Attack path graphs (initial access → crown jewels)
  - Risk-prioritized finding clusters
  - Threat model with MITRE ATT&CK mapping
  - Executive risk narrative
  - Remediation priority matrix

> **🔗 Handoff**: Consumes ALL prior chapters. Feeds Chapter 12 (findings), Chapter 13 (automation).

---

## 11.1 Intelligence Correlation Quick Reference

| Task | Command | Input | Output |
|------|---------|-------|--------|
| Build asset graph | `graph build` | All assets | Graph DB |
| Find attack paths | `graph paths` | Source → Target | Path list |
| Cluster findings | `intel cluster` | All findings | Clusters |
| MITRE mapping | `intel mitre` | Findings | ATT&CK matrix |
| Risk scoring | `intel risk` | Findings + context | Priority scores |
| Crown jewel analysis | `intel crown-jewel` | Assets + paths | Critical paths |
| Diff analysis | `intel diff` | Baseline → Current | Changes |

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
      → SSRF on app.examplecorp.com (Ch5: ssrf-metadata)
      → AWS Metadata Service (169.254.169.254)
      → IAM Role "EC2-Instance-Role" (Ch10: AdministratorAccess)
      → RDS DescribeDBInstances → prod-db identifier
      → RDS ModifyDBInstance → PubliclyAccessible=true
      → Internet → prod-db:3306 (no auth required)
      → Database dump
  
  PATH 2 - RISK: 9.2/10 (CRITICAL)
    Internet
      → Spring4Shell on 10.0.1.5:8080 (Ch9: CVE-2022-22965)
      → RCE as tomcat user
      → SSH key reuse → 10.0.10.10 (App server)
      → Config file → DB credentials
      → Direct DB connection → prod-db:3306
  
  PATH 3 - RISK: 8.7/10 (HIGH)
    Internet
      → Phishing → Corp user credentials
      → VPN access (10.0.100.0/24)
      → SMB null session → DC01 BACKUPS share (Ch9)
      → NTDS.dit extraction → Domain Admin hash
      → DCSync → All domain hashes
      → Pass-the-hash → 10.0.20.10 (DB server, Domain Admin local admin)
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
    - SSRF → Metadata (CRITICAL)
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
     Path: Internet → SSRF → Metadata → Admin → All resources
  
  2. [9.7] SMB Null Session on DC01 (BACKUPS share RW)
     CVSS: 9.8 | Exploitability: 0.9 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: VPN → Null session → NTDS.dit → Domain Admin
  
  3. [9.5] Spring4Shell on 10.0.1.5:8080
     CVSS: 9.8 | Exploitability: 0.8 | Impact: 9 | Blast: 80%
     Cluster: Web App Injection
     Path: Internet → RCE → SSH pivot → DB creds → Database
  
  4. [9.3] EKS Anonymous cluster-admin
     CVSS: 9.8 | Exploitability: 0.9 | Impact: 9 | Blast: 90%
     Cluster: AWS Identity Crisis
     Path: Internet → K8s API → Privileged pod → Node → Cloud
  
  5. [9.1] S3 Bucket "examplecorp-backups" Public RW
     CVSS: 9.0 | Exploitability: 1.0 | Impact: 9 | Blast: 95%
     Cluster: AWS Identity Crisis
     Path: Internet → Direct S3 access → DB backups, source code
  
  6. [8.9] KRBTGT Password Age > 5 years
     CVSS: 7.5 | Exploitability: 0.7 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: Hash → Golden Ticket → Domain persistence
  
  7. [8.7] Lambda "process-uploads" RCE via eval()
     CVSS: 8.8 | Exploitability: 0.9 | Impact: 8 | Blast: 70%
     Cluster: AWS Identity Crisis
     Path: S3 upload → Lambda trigger → RCE → Metadata → IAM
  
  8. [8.5] SSRF to AWS Metadata Service
     CVSS: 8.6 | Exploitability: 0.8 | Impact: 9 | Blast: 85%
     Cluster: Web App Injection
     Path: /api/fetch → 169.254.169.254 → IAM creds
  
  9. [8.3] BlueKeep on 3 Domain Controllers
     CVSS: 9.8 | Exploitability: 0.6 | Impact: 10 | Blast: 100%
     Cluster: Windows Domain Compromise
     Path: RDP → SYSTEM → Domain compromise
  
  10. [8.1] Kerberoasting 4 Service Accounts
      CVSS: 7.5 | Exploitability: 0.8 | Impact: 8 | Blast: 60%
      Cluster: Windows Domain Compromise
      Path: SPN → Hash → Crack → Service account access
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
  RISK REDUCTION: 67% (composite score 8.2 → 4.1)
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

> **⚡ Pro Tip**: Define crown jewels **early** (Day 1) with stakeholder input.

> **⚡ Pro Tip**: Attack paths **require graph DB** - ensure `graph build` runs first.

> **⚡ Pro Tip**: MITRE mapping **helps communicate** with blue team / SOC.

> **⚠️ Gotcha**: Graph paths **can explode** combinatorially. Use `--max-depth 6`.

> **⚠️ Gotcha**: Risk scoring **needs context** - adjust weights for your org.

> **⚠️ Gotcha**: Differential analysis **requires baseline** - save first scan!

> **⚠️ Gotcha**: Clusters **may overlap** - same finding in multiple clusters.

> **🔗 Handoff**: Chapter 12 (Findings) consumes:
> - Attack paths → finding context (exploit chain)
> - Clusters → finding grouping in report
> - MITRE tags → finding metadata
> - Risk scores → finding prioritization
> - Executive narrative → report introduction
> - Crown jewel paths → critical finding evidence