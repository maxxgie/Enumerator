# Engineering Audit and Development Plan

Date: 2026-11-28  
Scope: actual repository state at `C:\Users\maxwe\Downloads\projo\Enumerator`  
Method: source review of `scanner/`, `tests/`, `deploy/`, `.github/`, `pyproject.toml`, and `requirements*.txt`; full test run (`130 passed`).

## 1. Executive Assessment

The project is a **working single-node subdomain-takeover scanner with a broad platform skeleton**, not yet a complete enterprise security platform.

- Strong: takeover scan flow, fingerprinting, proof/risk scoring, reporting, basic API/auth, program/intelligence persistence.
- Weak: half-finished platform modules, in-memory queue, synchronous worker loop, no DB migrations, duplicate organization models, static dashboard without intelligence, missing API mutations, weak default secrets, and large untested modules.
- The latest intelligence work added real schema v8 models and collectors, but several are only partially integrated (DNS diff is incorrect, web/API collection is not deduplicated, infrastructure ASN inference is heuristic, dashboard/API/CLI coverage is incomplete).

**Recommendation:** do not add more advanced modules yet. Complete and harden the foundation and the existing takeover/intelligence path first, then add only missing modules with full DB/API/CLI/dashboard/tests.

## 2. Actual Module Map

Legend: **F** fully implemented, **P** partial, **M** missing, **W** weak/placeholder, **A** needs architectural change. Quality is 1–5.

| Module | Status | Quality | Missing / weak | Required improvement | Dependencies |
|---|---|---|---|---|---|
| `core/db.py` | F/A | 4 | No Alembic revisions; duplicate `Org` vs `Organization`; sparse FKs/indexes; `create_all` only | Add migrations, consolidate org models, add FKs/indexes, repository tests | SQLAlchemy |
| `core/config.py` | F | 4 | No env overrides; no secret redaction; restore not validated | Typed settings injection, env overrides, validation on restore | Pydantic, PyYAML |
| `core/scope.py` | F | 4 | Deny-only program scope impossible; no wildcard port/path | Support deny-only, explicit CIDR, API path rules | stdlib |
| `platform/auth.py` | F | 3.5 | Ephemeral JWT secret; plaintext API key lookup; no refresh/WebAuthn primary | Persistent secret from env/DB, hashed keys, refresh tokens, passkeys | passlib, PyJWT |
| `core/audit.py` | F | 4 | Rotation collision, full-file count | Add rotation indexes, query API | stdlib |
| `platform/queue.py` | P/A | 3 | In-memory only; priority truncation bug; no DLQ | DB-backed queue, correct priority, DLQ, cancellation persistence | asyncio, DB |
| `platform/worker.py` | P | 2 | `asyncio.run` per job; no heartbeat/graceful shutdown | Async worker loop, heartbeat, signal handling | DB |
| `platform/workers.py` | F | 3.5 | Lock holder is timestamp; non-atomic; quota off-by-one | Atomic DB lock, owner IDs, correct quota | SQLAlchemy |
| `reporting/report.py` | F | 3 | Jinja autoescape off; minimal SARIF; sync writes | Autoescape, richer SARIF, async/atomic writes | Jinja2, ReportLab |
| `reporting/reporting.py` | P/W | 2 | Hardcoded signing secret; signs path not content; scheduler never runs | Env secret, content digest, scheduler runner | DB, Jinja2 |
| `reporting/web.py` | P | 3 | Static; no intelligence/alerts; no live updates | Add intelligence/alerts sections, autoescape, `/dashboard` route | Jinja2 |
| `risk/assets.py` | P/A | 3 | File-backed duplicate of DB assets; no locking | Merge into DB asset inventory | DB |
| `risk/findings.py` | F | 4 | No RBAC/audit integration; reopen closed allowed | Add RBAC/audit, state transition policy | DB |
| `discovery/discovery.py` | F | 3 | Recursive no-op; unbounded permutation; broad excepts; active bruteforce bypasses egress guard | Implement recursive, cap expansion, typed errors, guard | httpx, DNS |
| `discovery/resolver.py` | F | 4 | Cache never expires; history not saved; single wildcard probe | TTL cache, save history, two-probe wildcard | dnspython |
| `verify/verifier.py` | F | 3 | Blocking TLS/screenshot in async; breaker/failed ambiguity; cleartext fallback | Async/threaded TLS, blocked flag, HTTPS-only default | httpx, Playwright |
| `verify/fingerprints.py` | F | 4 | Substring CNAME match; duplicate config entries shadowed | Label-boundary match, dedupe/validate config | PyYAML |
| `verify/proof.py` | F | 3 | Any HTTP status adds proof; hardcoded weights | Only 2xx/3xx proof, configurable weights | stdlib |
| `verify/validate.py` | F | 3 | Only last snapshot; safe PoC is advice only | Time-series history, real canary verification | stdlib |
| `risk/risk.py` | F | 3 | Hardcoded weights; ignores validation/TLS/wildcard; Azure impact mismatch | Configurable model, use all signals | stdlib |
| `risk/monitor.py` | P | 3 | Stores full results; no scheduler integration; no severity diff | Summary snapshots, scheduler, alert bridge | stdlib |
| `risk/alerts.py` | F | 3 | Exact-match rules; no notify bridge; in-memory analytics | Operators, notify bridge, SQL aggregation | DB |
| `platform/intelligence.py` | F | 4 | No target CRUD API; cert/score partial; report limited | Complete target lifecycle, score factors, report sections | DB |
| `platform/dns_intel.py` | P/W | 2 | `diff()` compares identical sets; cache no eviction | Correct history diff, TTL eviction, tests | dnspython |
| `platform/infrastructure.py` | P/W | 2 | ASN/org inferred from cloud CIDR prefix, not real | Use real offline dataset or optional API; label heuristic | ipaddress |
| `platform/tech_intel.py` | F | 3 | Regex-only; no Wappalyzer-style fingerprints | Expand signatures, confidence calibration | DB |
| `platform/web_intel.py` | P | 3 | No dedupe; no robots/sitemap; no JS source maps; shallow forms | Dedupe, robots/sitemap, source maps, depth/limits | httpx |
| `platform/api.py` | P | 3 | Read-heavy; no target/finding mutations; no dashboard route; framework router drift | Complete REST surface, OpenAPI examples, dashboard route | FastAPI |
| `main.py` | F | 4 | Large; no target-add; no scheduler/report runner; config dict passing | Split commands, add target/scheduler, typed config | Click, Rich |
| `deploy/*` | P | 3 | K8s/Helm incomplete; no network policies/PDB/HPA | Complete manifests, secrets, probes, HPA | Docker/K8s |
| `ci.yml` | F | 4 | No lint/typecheck/security scan; no integration matrix | Add ruff/mypy/bandit, integration tests | GitHub Actions |
| `requirements.lock` | W/A | 1 | 220 packages incl. torch/langchain/chromadb unrelated | Split prod/dev locks, remove unused | pip-tools |

## 3. Missing Modules (must be built only after foundation)

1. Vulnerability research / exploit playbooks (`specs/10`).
2. Knowledge base / evidence graph search (`specs/17`).
3. Browser automation beyond screenshots (`specs/11`).
4. Access-control governance / approval workflow (`specs/08`).
5. Analytics warehouse / trend retention (`specs/20`).
6. Continuous scheduler runner for reports/monitoring (`specs/18`).
7. Full certificate transparency / infrastructure enrichment.
8. Real API authentication/authorization for `/metrics` and `/dashboard`.

## 4. Development Plan

### Phase 1 — Foundation hardening (P0)
- Add Alembic baseline + migration for schema v8; keep `create_all` only for dev.
- Consolidate `Org`/`Organization`; add tenant/org foreign keys.
- Make JWT secret persistent (`SCANNER_JWT_SECRET`), hash API keys, add refresh/session revocation tests.
- Replace in-memory `ScanQueue` with DB-backed queue; fix priority and DLQ.
- Make worker loop async with heartbeat/graceful shutdown.
- Add report content signing and Jinja autoescape.
- Acceptance: migration up/down, auth restart persistence, queue restart recovery, worker cancellation, report tamper detection.

### Phase 2 — Complete takeover engine (P0)
- Fix CNAME label-boundary matching and dedupe fingerprints.
- Implement recursive discovery with depth/cap; route active bruteforce through egress guard.
- TTL DNS cache + history; two-probe wildcard.
- Async TLS/screenshot; distinguish blocked vs failed; HTTPS-only default.
- Proof only on 2xx/3xx; configurable weights; risk uses validation/TLS/wildcard/criticality.
- Acceptance: regression tests for false positives, wildcard, CDN, auth-protected hosts, restart/resume.

### Phase 3 — Complete intelligence path (P1)
- Fix DNS diff; add cache eviction.
- Real infrastructure enrichment (offline dataset or optional API; no fake ASN).
- Dedupe web/JS/API records; add robots/sitemap/source maps.
- Target lifecycle API/CLI; certificate expiry; graph queries; report sections.
- Acceptance: end-to-end target → DNS → cert → tech → web → API → score → report.

### Phase 4 — API/dashboard/CLI parity (P1)
- Add REST mutations: targets, findings transitions, notes, evidence, report generation.
- Add `/dashboard` live HTML and intelligence/alerts sections.
- Add CLI `target add`, `report run due`, `monitor run`.
- Acceptance: every DB-backed feature reachable from API, CLI, dashboard.

### Phase 5 — Scale/security (P2)
- Persistent queue + worker autoscaling; DB indexes; bulk persistence.
- Tenant isolation enforcement; API key hashing; metrics auth; dependency hygiene.
- Acceptance: restart recovery, 10k-host smoke, tenant isolation tests, security scan.

### Phase 6 — Testing/docs (P2)
- Add integration tests for API, worker, queue, auth, report signing, intelligence.
- Add ruff/mypy/bandit to CI; split locks.
- Acceptance: CI green, coverage report, no placeholder modules.

## 5. Immediate Backlog (next commits)

1. [x] Fix `DNSEngine.diff()` and add tests.
2. [x] Fix report signing/autoescape.
3. [x] Add persistent JWT secret + API key hashing.
4. [x] Add DB-backed queue and async worker.
5. [x] Add API target/finding mutations + dashboard route.
6. [x] Add intelligence dashboard section.
7. [x] Add Alembic baseline.
8. [x] Remove `requirements.lock` bloat; CI still needs lint/typecheck hardening.
9. [x] Consolidate duplicate `Org`/`Organization` models.
10. [x] Fix recursive discovery, resolver cache TTL, verifier async/blocking, proof scoring.
11. [x] Add queue DLQ and priority/cancellation persistence.
12. [x] Wire report scheduler into CLI and run reports.
13. [x] Add API key migration/reset command for legacy plaintext keys.
14. [x] Add Alembic migration tests and existing-DB upgrade path.

## 6. Risks

- Schema changes without migrations will break existing SQLite DBs.
- API key hashing breaks existing plaintext keys; requires migration/reset.
- Queue/worker changes can break distributed smoke tests.
- Consolidating org models touches auth/tenancy/API.
- Dashboard autoescape may change rendered HTML tests.