# 22 — Attack Surface Intelligence Engine

**Status:** foundation layer, additive. **Depends on:** 01 Program & Scope, existing `risk/assets.py`, `platform/intel.py`, `core/db.py`.
**Preserves:** all existing discovery, scanning, reporting, and CLI behavior. Domain enumeration remains a pluggable source; this module normalizes and enriches whatever sources produce.

## 1. Purpose
Answer “What do we know about this target?” before vulnerability testing. Collect, normalize, analyze, score, relate, version, and visualize authorized information about domains, DNS, certificates, infrastructure, technologies, applications, APIs, and JavaScript.

## 2. Scope
In: target/org/program profiles, scope inheritance, intelligence records, DNS/domain intel, subdomain profiles, infrastructure, certificates, tech fingerprinting, web app mapping, JS intel, API discovery, history, relationship graph, scoring, change monitoring, dashboard/reporting.
Out: active exploitation; out-of-scope collection; external SaaS dependency.

## 3. Data model
- `intelligence_records`: id, program_id, asset_id nullable, kind, source, confidence (0-100), data JSON, fetched_at, created_at.
- `dns_records`: id, asset_id, record_type, name, value, ttl, source, observed_at.
- `certificates`: id, asset_id, serial, subject, issuer, sans JSON, not_before, not_after, sha256, source, observed_at.
- `tech_hits`: id, asset_id, name, category, version, method, confidence, observed_at.
- `asset_relations`: id, program_id, src_type, src_value, dst_type, dst_value, relation, confidence, created_at.
- `asset_timeline`: id, program_id, asset_value, event, old_value, new_value, source, created_at.
- `intelligence_scores`: asset_value, exposure, tech_risk, importance, auth_presence, sensitivity, total, reasons JSON, computed_at.

Existing `assets`/`subdomains`/`domains` remain the canonical inventory; intelligence tables enrich them.

## 4. Interfaces
CLI: `intelligence run --program --target`, `intelligence show --asset`, `intelligence graph --out`, `intelligence changes --since`, `intelligence score`, `intelligence report`, `intelligence export --format json|graphml`, `intelligence import --file`.
API: `/api/intelligence/records`, `/api/intelligence/assets/{value}`, `/api/intelligence/graph`, `/api/intelligence/changes`, `/api/intelligence/scores`, `/api/intelligence/report`, `/api/intelligence/memory/compare`, `/api/intelligence/memory/compare-programs`.
Dashboard: Target Intelligence pages (overview, assets, domains, DNS, certificates, technologies, applications, APIs, JS findings, graph, timeline, risk ranking).

## 5. Collection workflow
1. Resolve program scope (01) and build `ProgramScope`.
2. Run enabled sources (passive DNS, CT, archive, crawl, TLS, HTTP, JS, API, external opt-in).
3. Normalize every item to an intelligence record with source, timestamp, confidence, asset relation.
4. Upsert assets/relations/timeline; dedupe by (kind, asset, value, source).
5. Score assets; detect changes vs previous snapshot.
6. Emit graph/report/dashboard updates.

## 6. Source adapters
- DNS: A/AAAA/CNAME/MX/TXT/NS/SPF/DMARC/DKIM via existing resolver.
- CT: crt.sh via existing `Intel`; cert SAN extraction.
- HTTP/TLS: existing verifier/TLS.
- Tech: local signature DB (module 16) + headers/body/JS.
- Crawl/JS/API: modules 04/06/07 when available; otherwise records remain empty, never fabricated.
- External opt-in: VirusTotal/Shodan/Censys/SecurityTrails only with keys; `available=False` otherwise.

## 7. Normalization
Canonical asset value lowercase, strip trailing dot. Types: domain, subdomain, ip, url, api, cert, technology, application. Confidence 0-100 with method. Conflicts retain all records; latest wins for profile view but history preserved.

## 8. Scoring
Total = weighted(exposure, tech_risk, business importance, auth presence, data sensitivity, historical churn). Reasons explainable. Admin/auth/api/production keywords raise importance; login/upload/API raise exposure; outdated tech raises risk. Score is advisory, never auto-attack.

## 9. Change monitoring
Snapshot diff by kind+value: added/removed/changed. Timeline records first/last seen, provider/NS changes, cert changes, tech changes, endpoint changes. `intelligence changes --since` returns diff.

## 10. Graph
Nodes typed; edges typed (cname/ip/cert/tech/hosts/depends_on). Export JSON/CSV/GraphML; dashboard renders. No external graph DB.

## 11. Evidence & reporting
Intelligence report includes overview, inventory, tech, infra, risk ranking, changes, relationships; exports md/html/pdf/json via existing reporting.

## 12. Intelligence Bundle Export/Import
Full intelligence state export/import for program portability and cross-assessment comparison.
- `intelligence export --format json` — Complete bundle: graph, evidence, reasoning, knowledge base, research notes.
- `intelligence export --format graphml` — GraphML for external graph analysis tools.
- `intelligence import --file` — Restore bundle into a program.

## 13. Multi-Program Comparison
Cross-program intelligence comparison via API and memory engine.
- `/api/intelligence/memory/compare-programs?program_id=X&other_program_id=Y` — Compare assets, findings, severity distributions, and overlap percentage between two programs.
- `IntelligenceMemory.compare_programs(other_program_id)` — Python API for programmatic comparison.

## 14. Performance
Async collection, queue/worker reuse, per-source caching, dedupe, incremental updates, indexes on (program_id, kind, asset), bounded result sets.

## 13. Security
Fail-closed scope; RBAC per program; audit; encryption at rest for notes/evidence; secrets redacted; input validation; rate limits/egress guard.

## 14. Tests
Unit: normalization, scoring, dedupe, diff, graph, cert parse. Integration: seeded sources → records → score → report. Negative: out-of-scope source rejected.

## 15. Acceptance
For an authorized target, the platform produces a complete, source-attributed intelligence picture with assets, relationships, technologies, history, risk ranking, and change diff — without external SaaS.

## 16. Integration
`platform/intelligence.py`; DB schema v6; `main.py intelligence`; API routers; dashboard 19; reporting 15; modules 02/03/16 consume it.

## 17. Non-goals
No domain enumeration brute force by default (pending module 03); no exploitation; no paid API requirement.