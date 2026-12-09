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

> **🔗 Handoff**: Consumes Chapter 2 passive DNS/ASN data. Feeds Chapter 10 (cloud), Chapter 11 (attack paths).

---

## 9.1 Network Scanning Quick Reference

| Task | Command | Scope |
|------|---------|-------|
| Host discovery | `network discover` | CIDR → live hosts |
| Port scan | `network scan` | Hosts → open ports |
| Service enum | `network services` | Ports → service/version |
| OS fingerprint | `network os` | Hosts → OS |
| Vuln scan | `network vuln` | Hosts → CVEs |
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
  
  DMZ (10.0.1.0/24) → App (10.0.10.0/24):
    ALLOW: TCP 80,443,8080,8443 (from DMZ web to app)
    ALLOW: TCP 3306,5432 (from app to DB)
    DENY: All other (default deny)
  
  Mgmt (10.0.30.0/24) → All:
    ALLOW: TCP 22, 5985, 5986 (SSH, WinRM)
    ALLOW: ICMP
    DENY: All other
  
  Corp (10.0.100.0/24) → DMZ:
    ALLOW: TCP 80,443 (web access)
    DENY: All other
  
  [yellow]ISSUES[/yellow]:
    1. DMZ → DB direct access (3306, 5432) - SHOULD go through App tier
    2. Mgmt → Corp unrestricted - lateral movement path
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
      → SMB (445) → 10.0.1.50 (DC01) [Null session + BACKUPS share RW]
      → DCSync → Domain Admin hash
      → Pass-the-hash → 10.0.20.10 (DB) [Domain Admin has local admin]
  
  PATH 2:
    10.0.100.50 (Corp)
      → RDP (3389) → 10.0.1.51 (DC02) [BlueKeep vuln]
      → SYSTEM shell → Domain compromise
  
  PATH 3:
    10.0.100.50 (Corp)
      → Web (443) → 10.0.1.5 (DMZ Web) [Spring4Shell RCE]
      → SSH (22) pivot → 10.0.10.10 (App) [SSH key reuse]
      → DB (3306) → 10.0.20.10 (DB) [App has DB creds]
  
  PATH 4:
    10.0.100.50 (Corp)
      → WinRM (5985) → 10.0.1.52 (DC03) [Weak admin creds]
      → DCOM → 10.0.20.10 (DB)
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

> **⚡ Pro Tip**: Start with `--rate 1000` for discovery, increase if network allows.

> **⚡ Pro Tip**: `network paths` **requires credentials** for accurate AD mapping.

> **⚡ Pro Tip**: Kerberoasting **yields offline cracks**. Save hashes for later.

> **⚠️ Gotcha**: SMB null sessions **may be blocked** by GPO. Test anyway.

> **⚠️ Gotcha**: SNMP default communities **often work** on network gear.

> **⚠️ Gotcha**: Network vuln scan **generates traffic**. Coordinate with blue team.

> **⚠️ Gotcha**: RDP BlueKeep **can crash hosts**. Use `--safe-checks` if available.

> **⚠️ Gotcha**: Segmentation analysis **infers rules** from port scans. Verify with network team.

> **🔗 Handoff**: Chapter 10 (Cloud) consumes:
> - VPN endpoints from SNMP → cloud connection testing
> - Public IPs from DMZ → cloud asset correlation
> 
> Chapter 11 (Attack Paths) consumes:
> - Lateral movement paths → graph edges
> - AD delegation → privilege escalation chains
> - Network vulns → initial access nodes
> - SMB shares → data exfiltration paths