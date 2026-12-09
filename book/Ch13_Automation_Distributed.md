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

> **🔗 Handoff**: Consumes Chapter 12 (remediation tracker, Jira/GitHub sync). Enables continuous security posture.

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
    passive:     ████████████ 100% (worker-01, worker-03, worker-04)
    active:      ████████████ 100% (worker-01, worker-05, worker-06)
    web:         ███████████  90%  (worker-02, worker-07, worker-08)
    vuln:        ████████     55%  (worker-01, worker-02, worker-03, worker-04)
    browser:     ██████       40%  (worker-07, worker-08)
    cloud:       ████████████ 100% (worker-02)
    network:     ████████████ 100% (worker-05, worker-06)
    intel:       ░░░░░░░░░░     0%   (pending)
  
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
    🔴 2024-01-15 10:15 - Critical finding: S3 bucket public (asset: examplecorp-new-bucket)
    🟡 2024-01-15 09:30 - Regression: BlueKeep on DC02 (was patched)
    🟢 2024-01-15 08:00 - New asset: api.v3.examplecorp.com (subdomain)
    🔵 2024-01-14 22:00 - Cert expiry: *.examplecorp.com (15 days)
  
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
# GitHub push → incremental scan
enumerator webhook create --name "github-push-scan" \
  --source github \
  --events "push,merge" \
  --filter 'ref=="main" OR ref=="develop"' \
  --action 'tasks.execute' \
  --params '{"task": "regression-incremental", "params": {"commit": "{{commit_sha}}"}}' \
  --db scanner.db

# Jira ticket closed → validation scan
enumerator webhook create --name "jira-validation" \
  --source jira \
  --events "issue_updated" \
  --filter 'status=="Done" AND labels.contains("security")' \
  --action 'tasks.execute' \
  --params '{"task": "validation-scan", "params": {"finding_id": "{{issue_key}}"}}' \
  --db scanner.db

# New subdomain discovered → passive recon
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

> **⚡ Pro Tip**: Start with **incremental scans in CI/CD**, full scans scheduled.

> **⚡ Pro Tip**: Distributed workers **need network access** to targets. Plan VPC peering.

> **⚡ Pro Tip**: Monitoring rules **tune frequency** - critical=5m, assets=15m, certs=1d.

> **⚠️ Gotcha**: Task parameters **use Jinja2** - escape in shell scripts.

> **⚠️ Gotcha**: Worker registration **requires coordinator URL** accessible from workers.

> **⚠️ Gotcha**: CI/CD gates **fail fast** - only block on critical, warn on high.

> **⚠️ Gotcha**: Webhook secrets **must be validated** - verify signatures.

> **⚠️ Gotcha**: Team permissions **are additive** - most permissive wins.

> **⚠️ Gotcha**: Validation tasks **need reproduction steps** - document in finding.

> **🔗 Full Circle**: Automation feeds back to Chapter 1:
> - New assets → recon config updates
> - New findings → auth profile updates
> - Regressions → scope rule updates
> - Drift alerts → fingerprint updates
> - Team feedback → program/team structure