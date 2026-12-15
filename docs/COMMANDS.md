# Command Reference

All commands are run from the project root (`C:\Users\maxwe\Downloads\projo\Enumerator`)
inside the virtualenv, using the module form:

```powershell
python -m scanner.main <command> [options]
```

> **Legal / safety:** set `scope.allow` in `scanner/config.yaml` to a root you are
> authorized to test. Start with `--passive`. Out-of-scope roots are rejected.

---

## 1. Scan

Full scan pipeline: discovery → resolve → verify → fingerprint → risk → report → persist.

```powershell
# Passive (public logs only, no active probing)
python -m scanner.main scan full example.com --passive

# Active with config, speed profile and DB
python -m scanner.main scan full example.com --config scanner/config.yaml --speed deep --db scanner.db

# Custom output dir, no resume, JSON dashboard
python -m scanner.main scan full example.com --output reports/acme --no-resume --dashboard reports/acme/dash.html

# Modular workflows share the database and skip completed modules
python -m scanner.main scan recon example.com --program 1
python -m scanner.main scan crawl example.com --program 1
python -m scanner.main scan intelligence example.com --program 1
python -m scanner.main scan takeover example.com --program 1
python -m scanner.main scan security example.com --program 1 --check headers --check tls
python -m scanner.main scan report example.com --program 1 --output reports/acme
python -m scanner.main workflow status example.com --program 1
```

Use `--force` to rerun a completed module. Missing dependencies run automatically unless strict mode is used.

| Option | Default | Meaning |
|--------|---------|---------|
| `--config` | `scanner/config.yaml` | Config path |
| `--passive` | off | Passive discovery only |
| `--output` | config `report_dir` | Report output directory |
| `--speed` | config | `fast` / `normal` / `deep` |
| `--proxy` | none | HTTP proxy URL |
| `--no-resume` | off | Ignore checkpoint, start fresh |
| `--metrics-port` | none | Expose Prometheus `/metrics` on this port during scan |
| `--monitor` | off | Continuous-monitoring diff |
| `--notify` | off | Notify on confirmed vulns |
| `--custom-fingerprints` | none | Extra fingerprints YAML |
| `--db` | `scanner.db` | Platform DB path |
| `--dashboard` | none | Write HTML dashboard to path |
| `--serve` | none | Serve REST API on this port after scan |

---

## 2. Serve (REST API + dashboard)

```powershell
python -m scanner.main serve --db scanner.db --port 8000
# API:  http://127.0.0.1:8000
# Docs: http://127.0.0.1:8000/docs
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--db` | `scanner.db` | Database path |
| `--host` | `0.0.0.0` | Bind host |
| `--port` | `8088` | Bind port |

### API endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/version` | Name + version |
| GET | `/api/health` | DB health |
| GET | `/metrics` | Prometheus exposition (when telemetry configured) |
| GET | `/api/sso/providers` | Configured SSO providers |
| POST | `/api/login` | Username/password → JWT |
| GET | `/api/stats` | Scan stats |
| GET | `/api/severity` | Severity breakdown |
| GET | `/api/providers` | Fingerprint providers |
| GET | `/api/domains` | Domains |
| GET | `/api/assets` | Assets (type/status/tag/min_criticality filters) |
| GET | `/api/assets/{asset_id}` | One asset |
| GET | `/api/assets/{asset_id}/relations` | Asset relationships |
| GET | `/api/assets/{asset_id}/history` | Asset history and timeline |
| GET | `/api/assets/{asset_id}/evidence?out_dir=...` | Write asset evidence bundle |
| GET | `/api/findings` | Findings |
| GET | `/api/findings/{finding_id}` | One finding |
| GET | `/api/scans` | Scans |
| POST | `/api/scans` | Enqueue a scan (202) |
| GET | `/api/reports` | Reports |
| GET | `/api/audit` | Audit log |
| POST | `/api/webhook` | Incoming webhook |
| GET | `/api/analytics` | Analytics |
| WS | `/ws/live` | Live updates |

Example with an API key:

```powershell
curl.exe -H "X-API-Key: <key>" http://127.0.0.1:8000/api/stats
```

---

## 2a. GUI (local operations console)

```powershell
python -m scanner.main gui --db scanner.db --config scanner/config.yaml --port 8090
# Console: http://127.0.0.1:8090/gui
```

The GUI is served locally by FastAPI/uvicorn. HTML, CSS, JavaScript, charts and
themes are bundled in `scanner/gui/`; no CDN or external network asset is used.
The first run creates an administrator account, then the console exposes 35
pages backed by the existing database, workflow engine, queue, crawler, reports,
metrics and RBAC.

| Option | Default | Meaning |
|--------|---------|---------|
| `--db` | `scanner.db` | Database path |
| `--config` | `scanner/config.yaml` | Config path |
| `--host` | `127.0.0.1` | Bind host |
| `--port` | `8090` | Bind port |

### Guided assessment

```powershell
python -m scanner.main assess example.com --authorize --modules recon,takeover,report
python -m scanner.main assess
```

`assess` prompts for a target when omitted, enforces scope/authorization, creates
a domain target, and runs the selected workflow modules through the existing
engine.

---

## 3. Configuration

```powershell
python -m scanner.main config show --config scanner/config.yaml
python -m scanner.main config validate --config scanner/config.yaml
python -m scanner.main config export --config scanner/config.yaml --out config.export.yaml
python -m scanner.main config profile --config scanner/config.yaml --profile fast --kind scan
python -m scanner.main config backup --config scanner/config.yaml
```

| Subcommand | Options | Meaning |
|------------|---------|---------|
| `show` | `--config` | Print resolved config |
| `validate` | `--config` | Fail-fast validation |
| `export` | `--config`, `--out` | Export to file |
| `profile` | `--config`, `--profile`, `--kind` | Apply `fast/normal/deep`; kind `scan`/`environment` |
| `backup` | `--config` | Backup config |

---

## 4. Database

```powershell
python -m scanner.main db stats --db scanner.db
python -m scanner.main db health --db scanner.db
python -m scanner.main db backup --db scanner.db --out scanner.backup.db
python -m scanner.main db restore --db scanner.db --src scanner.backup.db
python -m scanner.main db purge --db scanner.db --retention-days 90
```

| Subcommand | Options | Meaning |
|------------|---------|---------|
| `stats` | `--db` | Row counts |
| `health` | `--db` | Integrity + schema version |
| `backup` | `--db`, `--out` | Copy DB |
| `restore` | `--db`, `--src` | Restore from copy |
| `purge` | `--db`, `--retention-days` | Delete old records |

---

## 5. Platform (legacy backup/restore)

```powershell
python -m scanner.main platform --db scanner.db --backup scanner.backup.db
python -m scanner.main platform --db scanner.db
```

---

## 6. Health (no network)

```powershell
python -m scanner.main health --db scanner.db --config scanner/config.yaml
```

Shows CPU, memory, DB integrity and schema version.

---

## 7. Reports / dashboard

```powershell
python -m scanner.main report dashboard --db scanner.db --out reports/dashboard.html
```

---

## 8. Distributed worker (drains queued scan jobs)

```powershell
python -m scanner.main worker --db scanner.db --config scanner/config.yaml --worker-id w1 --max-jobs 1000
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--db` | `scanner.db` | DB path |
| `--config` | `scanner/config.yaml` | Config path |
| `--worker-id` | hostname | Worker identity |
| `--max-jobs` | `1000` | Stop after N jobs |

---

## 9. Task queue & scheduler (Phase 8)

```powershell
# Enqueue a task
python -m scanner.main tasks enqueue --name scan --queue default --priority 5 --payload '{"root":"example.com"}'

# Run a worker (exit after 1 idle poll)
python -m scanner.main tasks worker --queue default --name worker-1 --max-idle 1

# Queue statistics
python -m scanner.main tasks stats --db scanner.db

# Cron schedule (5-field: min hour dom mon dow)
python -m scanner.main tasks schedule-add --name nightly --cron "0 0 * * *" --task scan

# List schedules
python -m scanner.main tasks schedule-list --db scanner.db
```

| Subcommand | Options | Meaning |
|------------|---------|---------|
| `enqueue` | `--name`, `--queue`, `--priority`, `--payload` | Add task |
| `worker` | `--queue`, `--name`, `--max-idle` | Process tasks |
| `stats` | `--db` | Queue counts by status |
| `schedule-add` | `--name`, `--cron`, `--task` | Register cron |
| `schedule-list` | `--db` | Show schedules |

---

## 10. External intelligence (Phase 8, opt-in)

```powershell
# crt.sh (no key)
python -m scanner.main intel --host example.com --source crtsh

# All configured sources, ignore cache
python -m scanner.main intel --host example.com --refresh

# Keyed sources (configure keys in cfg; source reports available:false without a key)
python -m scanner.main intel --host example.com --source virustotal
python -m scanner.main intel --host example.com --source shodan
python -m scanner.main intel --host example.com --source censys
python -m scanner.main intel --host example.com --source securitytrails
```

| Option | Meaning |
|--------|---------|
| `--host` | Target host (required) |
| `--source` | `crtsh` / `virustotal` / `shodan` / `censys` / `securitytrails` |
| `--refresh` | Ignore cached results |

---

## 11. Interactive wizard

```powershell
python -m scanner.main interactive --config scanner/config.yaml --db scanner.db
```

Prompts for target, speed profile, passive mode and output dir.

---

## 12. Web crawler

```powershell
python -m scanner.main crawl run --program 1 --seed https://example.com/
python -m scanner.main crawl resume --program 1 --job 1
python -m scanner.main crawl endpoints --program 1
python -m scanner.main crawl js --program 1
python -m scanner.main crawl tech --program 1
```

See `docs/CRAWLER.md` for the full crawler CLI/API reference.

---

## 12a. HTTP security analysis

```powershell
python -m scanner.main http analyze --program 1 --job 1
python -m scanner.main http diff --program 1 --baseline 1
```

`http analyze` consumes crawl responses, evaluates header/cookie/CORS/cache/error/redirect rules, redacts sensitive values, and stores observations plus a baseline. `http diff` creates a current baseline and records changed fields. API: `GET /api/http/observations`, `POST /api/http/analyze`.

---

## 12b. JavaScript security analysis

```powershell
python -m scanner.main js collect --program 1 --job 1
python -m scanner.main js analyze --program 1 --job 1
python -m scanner.main js secrets --program 1 --kind aws_key
```

`js collect` downloads in-scope JavaScript supplied by a crawl job, extracts endpoints/secrets/libraries, follows source maps, and stores redacted evidence. `js analyze` re-processes stored files. `js secrets` lists hashed, redacted secret candidates. API: `GET /api/js/files`, `GET /api/js/secrets`, `GET /api/js/endpoints`, `POST /api/js/collect`, `POST /api/js/analyze`.

---

## 12c. API security testing

```powershell
python -m scanner.main api import --spec openapi.json --program 1
python -m scanner.main api discover --program 1
python -m scanner.main api test --kind idor --program 1 --authorize --identity session-a --identity session-b
python -m scanner.main api test --kind ratelimit --program 1 --authorize --endpoint 7
```

`api import` accepts OpenAPI, Postman, or a GraphQL SDL/introspection file and stores parsed endpoints. `api discover` imports specs already attached to a program. `api test` runs `idor|bola|ratelimit|sensitive|massassign|graphql` checks; active testing requires `--authorize`, and destructive HTTP methods are blocked unless `api.allow_destructive` is enabled. API: `GET/POST /api/api/specs`, `GET /api/api/endpoints`, `GET /api/api/tests`, `POST /api/api/discover`, `POST /api/api/test`.

---

## 12d. Access-control testing

```powershell
python -m scanner.main access profile add --program 1 --name alice --role user --cookies cookies.json
python -m scanner.main access test --program 1 --kind horizontal --authorize --profile alice --profile bob
python -m scanner.main access map --program 1
```

`access profile add` stores encrypted session cookies/storage state without passwords. `access test` replays stored API endpoints across authorized profiles, substitutes object identifiers, compares status/body/length, and records differential evidence. `access map` rebuilds the observed role/endpoint permission matrix. API: `GET/POST /api/access/profiles`, `GET/POST /api/access/tests`, `GET/POST /api/access/map`.

---

## 12e. Authentication security analysis

```powershell
python -m scanner.main auth analyze --program 1 --flow flow.json
python -m scanner.main auth jwt --program 1 --token-file token.txt
python -m scanner.main auth flows --program 1
```

`auth analyze` captures a sanitized login/registration/reset/session/OAuth/MFA flow and records non-destructive observations for cookie flags, rotation/expiry, OAuth state/PKCE/scope, MFA bypass indicators, and account-enumeration diffs. `auth jwt` parses token metadata and claims without storing the raw token; signature verification is opt-in via `--secret` and never cracks secrets. API: `GET /api/auth/flows`, `POST /api/auth/analyze`, `POST /api/auth/jwt`.

---

## 12f. Vulnerability research modules

```powershell
python -m scanner.main vuln scan --program 1 --class xss --location https://target.example/q --param q
python -m scanner.main vuln scan --program 1 --class sqli --location https://target.example/q --param q --baseline baseline.json
python -m scanner.main vuln show --program 1 --class xss
```

`vuln scan` runs evidence-driven, non-destructive checks for `xss|sqli|ssti|ssrf|redirect|upload|traversal` (plus internal `command`/`xxe`). Payloads are safe markers only (`vuln.payload_level: safe` by default, `balanced` adds more); every candidate requires a differential response and a negative control and never relies on a signature alone. Egress is guarded to in-scope http(s) targets, private/loopback is blocked unless `vuln.allow_private` is set, and no external collaborator is contacted unless `vuln.collaborator_domain` is configured. `vuln show` lists recorded candidates. API: `GET /api/vuln/candidates`, `POST /api/vuln/scan`.

```powershell
python -m scanner.main research deep-assessment --program 1
python -m scanner.main research deep-assessment --program 1 --record
```

`research deep-assessment` runs offline trust-boundary/flow reasoning over stored endpoint profiles (dry-run unless `--record`): persists boundary hypotheses, `boundary_analysis` decisions and profile trust annotations, and enqueues classification-aware crawl re-queues. See `docs/deep_assessment.md`. API: `GET /api/intelligence/deep-assessment`, `POST /intelligence/deep-assessment`.

```powershell
python -m scanner.main research source-assessment --program 1 --path C:\src\app
python -m scanner.main research source-assessment --program 1 --path C:\src\app --record
```

`research source-assessment` statically analyses a local source tree (dry-run unless `--record`): Python AST taint tracking, multi-language sink heuristics and an optional Semgrep pass (`--semgrep-config`, or `.semgrep.yml` in the tree) find user-input flows to dangerous sinks; correlated sinks persist as planner hypotheses plus `source_analysis` decisions. See `docs/source_assessment.md`. API: `GET|POST /api/intelligence/source-assessment`, `GET|POST /intelligence/source-assessment` (`path` is a server-local directory).

---

## 12g. Browser automation

```powershell
python -m scanner.main browser session new --program 1 --storage-file state.json
python -m scanner.main browser record --program 1 --name login --actions actions.json
python -m scanner.main browser run --program 1 --workflow 1
python -m scanner.main browser show --program 1
```

`browser session new` creates a session with encrypted storage state. `browser record` persists a JSON action list (`navigate`/`click`/`type`/`type_secret`/`wait`/`screenshot`) as a reusable workflow. `browser run` replays a workflow through Playwright (headless by default, `browser.headless`), guards every navigation to in-scope http(s) hosts, intercepts request/response with redaction, captures DOM snapshots and PNG screenshots, and emits evidence events. Secrets are entered via `type_secret` handles and never stored. API: `GET /api/browser/runs`, `POST /api/browser/run`.

---

## 12h. Vulnerability validation

```powershell
python -m scanner.main validate candidate --program 1 --id 42
python -m scanner.main validate run --program 1
python -m scanner.main validate report --report scan.json
```

`validate candidate` reproduces a recorded vulnerability candidate (spec 10) with the same non-destructive markers, compares the fresh response to a baseline and a negative control, scores confidence (reproducibility, differential strength, context correctness, negative control, uniqueness), and only promotes the candidate to a confirmed finding when the score clears `validation.threshold` and the negative control stays clean. Confirmed findings are linked through `finding_links` with paired request/response evidence, marker, and timeline. `validate run` lists validations and their replay runs. `validate report` preserves the original JSON-report re-validation and safe PoC bundles. Replay is scope-guarded and rate-limited; secrets are redacted. API: `GET /api/validate`, `POST /api/validate`.

---

## 13. Tests

```powershell
python -m pytest tests/ -q          # full suite (347)
python -m pytest tests/test_phase8.py -q
```

---

## 13a. Findings, evidence, reports, and timelines

```powershell
# Finding lifecycle
python -m scanner.main findings list --db scanner.db --program 1
python -m scanner.main findings show 42 --db scanner.db
python -m scanner.main findings transition 42 reviewing --db scanner.db
python -m scanner.main findings assign 42 alice --team red --db scanner.db
python -m scanner.main findings severity 42 high --reason "confirmed" --db scanner.db
python -m scanner.main findings comment 42 "triaged" --db scanner.db
python -m scanner.main findings board --db scanner.db
python -m scanner.main findings timeline 42 --db scanner.db
python -m scanner.main findings cvss 42 "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" --db scanner.db
python -m scanner.main findings cwe 42 CWE-89 --db scanner.db
python -m scanner.main findings dedupe 43 42 --db scanner.db
python -m scanner.main findings promote --program 1 --candidate 7 --evidence-id ev-123 --db scanner.db

# Evidence (versioned finding attachments — spec 13)
python -m scanner.main evidence attach --finding-id 42 --file proof.txt --db scanner.db
python -m scanner.main evidence list --finding-id 42 --db scanner.db
python -m scanner.main evidence verify --finding-id 42 --db scanner.db

# Evidence store (centralized, tamper-evident — spec 14)
python -m scanner.main evidence add --program 1 --kind request --file req.txt --tags recon --db scanner.db
python -m scanner.main evidence show 7 --db scanner.db
python -m scanner.main evidence verify-chain --program 1 --db scanner.db
python -m scanner.main evidence export --program 1 --out reports/evidence_bundle --db scanner.db

# Reports
python -m scanner.main reports generate --program 1 --out reports --format all --db scanner.db
python -m scanner.main reports executive --program 1 --out reports --db scanner.db
python -m scanner.main reports list --db scanner.db
python -m scanner.main reports compare --previous reports/scan_a.json --current reports/scan_b.json
python -m scanner.main reports approve 1 --approver alice --dir reports --db scanner.db
python -m scanner.main reports sign 1 --dir reports --db scanner.db
python -m scanner.main reports verify 1 --dir reports --db scanner.db

# Bugcrowd per-finding report (spec 15)
python -m scanner.main report generate --finding 42 --format md --db scanner.db
python -m scanner.main report generate --finding 42 --format html --db scanner.db
python -m scanner.main report template list --db scanner.db
python -m scanner.main report template add --name custom --body-file tpl.md --db scanner.db

# Technology intelligence (spec 16)
python -m scanner.main tech detect --program 1 --db scanner.db
python -m scanner.main tech detect --program 1 --asset-id 5 --file resp.txt --db scanner.db
python -m scanner.main tech list --db scanner.db
python -m scanner.main tech list --program 1 --db scanner.db

# Research knowledge base (spec 17)
python -m scanner.main kb add --kind payload --title "SQLi" --tags sqli --body "' OR 1=1 --" --db scanner.db
python -m scanner.main kb list --tag sqli --db scanner.db
python -m scanner.main kb show 1 --db scanner.db
python -m scanner.main kb search "169.254" --db scanner.db
python -m scanner.main kb link 1 --finding-id 42 --db scanner.db
python -m scanner.main kb export --out reports/kb_export --db scanner.db

# Automation workflow engine (spec 18)
python -m scanner.main workflow create --program 1 --name pipeline --steps recon,assets,crawl,http,js,api,vuln,validate,report --db scanner.db
python -m scanner.main workflow run --workflow 1 --db scanner.db
python -m scanner.main workflow list --program 1 --db scanner.db
python -m scanner.main workflow logs 1 --db scanner.db
python -m scanner.main workflow schedule add --workflow 1 --cron "0 * * * *" --db scanner.db

# Platform dashboard (spec 19)
python -m scanner.main dashboard pages --role admin
python -m scanner.main dashboard show --program 1 --page findings --limit 25 --db scanner.db
python -m scanner.main dashboard risk --program 1 --db scanner.db

# Reporting & analytics (spec 20)
python -m scanner.main analytics summary --program 1 --db scanner.db
python -m scanner.main analytics trend --program 1 --metric risk_score --db scanner.db
python -m scanner.main analytics export --program 1 --format csv --out reports/analytics.csv --db scanner.db

# Security & quality controls (spec 21)
python -m scanner.main quality audit --program 1 --db scanner.db
python -m scanner.main quality retention --days 365 --db scanner.db
python -m scanner.main quality hold add --program 1 --reason litigation --db scanner.db
python -m scanner.main quality hold list --program 1 --db scanner.db
python -m scanner.main quality hold remove --hold-id 1 --db scanner.db

# Attack Surface Intelligence (spec 22)
python -m scanner.main intelligence picture --program 1 --asset api.example.com --db scanner.db
python -m scanner.main intelligence run --program 1 --target example.com --db scanner.db

# Timeline and derived attack paths
python -m scanner.main timeline list --program 1 --db scanner.db
python -m scanner.main timeline network --program 1 --db scanner.db
python -m scanner.main timeline export --program 1 --out timeline.json --db scanner.db
python -m scanner.main attack-paths list --program 1 --max-depth 4 --db scanner.db
python -m scanner.main attack-paths graph --program 1 --out graph.json --db scanner.db

# Cloud, storage, GraphQL candidates, historical data
python -m scanner.main cloud list --program 1 --db scanner.db
python -m scanner.main storage list --program 1 --db scanner.db
python -m scanner.main graphql endpoints --program 1 --db scanner.db
python -m scanner.main historical urls --program 1 --db scanner.db
python -m scanner.main historical changes --program 1 --since 2026-01-01 --db scanner.db
```

`findings` commands use the persisted lifecycle state machine and append immutable
events. `evidence attach` stores a SHA-256 digest and `evidence verify` recomputes
it. `reports generate` renders from persisted findings; `reports sign/verify` use
the report-platform HMAC metadata. `attack-paths` are derived from stored asset
relationships and criticality, not fabricated records.

---

## 14. Optional integrations

Install only what you need; modules degrade gracefully when absent.

```powershell
pip install opentelemetry-sdk opentelemetry-exporter-otlp-proto-grpc  # tracing
pip install prometheus-client                                          # metrics (optional)
pip install redis                                                      # Redis queue backend
pip install fido2 signxml                                              # WebAuthn / SAML signature
playwright install chromium                                            # screenshots
```

Environment variables:

| Variable | Effect |
|----------|--------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Enables OTLP span export in `telemetry.py` |
## Engagement / registration / encryption

| Command | Effect |
|---------|--------|
| `engagement init --client X --roots a.com,b.com --program P` | Writes a scoped per-client config |
| `claim register --host x.example.com` | Runs credentialed auto-registration (S3/GitHub Pages) or reports manual |
| `db encrypt <file>` / `db decrypt <file>` | Encrypt/decrypt a file at rest (Fernet) |

`settings.retention_days` purges scans older than N days at startup. `settings.auto_register` registers confirmed claims during `scan --auto-claim`.

## Program & intelligence

| Command | Effect |
|---------|--------|
| `program init --name X --platform bugcrowd --user-id 1` | Create a program; creator becomes lead |
| `program list --user-id 1` | List only assigned programs for non-admins |
| `program show 1 --user-id 1` | Show program, scope version, and rules |
| `program set-status 1 --status closed --user-id 1` | Pause/close/reopen a program |
| `program scope add --program 1 --kind deny --value bad.example.com` | Add scope rule (deny wins) |
| `program scope remove --program 1 --rule-id 2` | Remove a rule and bump scope version |
| `program note add --program 1 --body "..."` | Add research note (encrypted when key is set) |
| `program history 1` | Program timeline |
| `program member add --program 1 --user 2 --role researcher --actor-id 1` | Lead-only invite |
| `program export 1 --out program.json` | Export program profile JSON |
| `scan TARGET --program 1 --user-id 1 --authorize` | Program-scoped scan with RBAC and status gate |
| `asset add --program 1 --value api.example.com --type api` | Create or update an asset |
| `asset list --program 1 --tag admin --min-criticality 80` | Filter assets by type/status/tag/criticality |
| `asset show --program 1 --value api.example.com` | Asset tags, relations, and history |
| `asset tag --program 1 --value api.example.com --tag admin` | Add a source-attributed tag |
| `asset criticality --program 1 --value api.example.com --score 90` | Set criticality/owner/status |
| `asset relations --program 1 --value api.example.com` | List CNAME/IP/cert/dependency links |
| `asset history --program 1 --value api.example.com` | Query asset timeline |
| `asset enrich --program 1 --root example.com` | Passive cloud/CDN/tech/criticality enrichment |
| `asset evidence --program 1 --value api.example.com --out-dir ev` | Snapshot, cert PEM, DNS diff, graph JSON/CSV |
| `asset export --program 1 --format csv --output assets.csv` | Export graph JSON/CSV |
| `recon run --program 1 --root example.com --mode passive` | Multi-source recon with provenance |
| `recon sources --program 1` | List recon source runs |
| `recon import --program 1 --path assets.json` | Import recon assets |
| `recon import-nmap --program 1 --path scan.xml` | Import nmap XML/grepable output |
| `recon export --program 1 --root example.com --out-dir ev` | Export manifest, raw source JSON, and diff |
| `crawl run --program 1 --seed https://example.com/ --auth-profile default` | Crawl with auth-aware encrypted session |
| `crawl import sitemap --program 1 --path sitemap.xml` | Import sitemap URLs |
| `crawl graph --program 1 --job 1 --output graph.json` | Export crawl URL graph |
| `intelligence ingest --program 1 --results results.json` | Normalize scan results into intelligence records |
| `intelligence score --program 1 --asset api.example.com` | Explainable asset risk score |
| `intelligence graph --program 1 --out graph.json` | Relationship graph |
| `intelligence changes --program 1 --since 2026-01-01` | Change timeline |
| `intelligence report --program 1 --out report.json` | Intelligence report |
| `intelligence collect --program 1 --target api.example.com` | Passive DNS + TLS + HTTP tech collection |
| `intelligence report --program 1 --out r.pdf --format pdf` | JSON/MD/HTML/PDF intelligence report |
| `intelligence export --program 1 --out bundle.json --format json` | Export intelligence bundle (JSON or GraphML) |
| `intelligence import --program 1 --file bundle.json` | Import intelligence bundle from JSON |
| `parameters collect --program 1` | Aggregate + classify parameters into `parameter_intel` |
| `parameters list --program 1 [--risk high]` | List collected parameters |
| `parameters dangerous --program 1` | List high-risk parameters |
| `parameters stats --program 1` | Parameter counts by risk/location/category |
| `parameters export --program 1 --out params.json` | Export parameter intelligence |

## Analysis workflow modules (specs 05-12)

`workflow run` now includes batch-safe analysis modules that process
already-collected data offline (no active testing):

| Module | Purpose |
|--------|---------|
| `api` | Discover API endpoints from crawl/JS evidence |
| `access` | Rebuild role/endpoint permission matrix |
| `http` | Analyze HTTP observations (latest crawl job) |
| `js` | Analyze collected JavaScript (latest crawl job) |

Presets: `api-app` (recon→crawl→api→access→http→js→report); `full` includes
these. Dashboard pages added: `http`, `js`, `access`, `auth`, `vuln`,
`browser`, `validate`. See `docs/FEATURES.md`.
