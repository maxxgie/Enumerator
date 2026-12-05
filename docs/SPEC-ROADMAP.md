# Specification Roadmap & Progress Tracker

Spec 22 is the completed foundation. Development continues from Spec 23.
Each spec is implemented incrementally: analyze → implement → test → document → mark complete.
**Do not implement the whole roadmap at once. One spec at a time; test/integrate before next.**

## Audit summary (verified against code, not assumptions)

**Preserve (do not rebuild):** Spec 22 platform; `VulnResearchEngine`, `AccessTestingEngine`,
`ApiTestingEngine`, `AuthSecurityEngine`, `ValidationEngine`, `MisconfigChecks`; all DB tables/
records; crawler/`js_intel`/`param_intel`/`api_testing` discovery; `EgressGuard`/`ScopeGuard`;
findings/evidence/reporting; workers/queue/scheduler.

**Verified lifecycle coverage today:**
- Discovery: `api_testing.discover()` (crawl+JS) ✅; `vuln_research`/`auth_security` ❌ (manual);
  `access_control` 🟡 (stored endpoints only).
- Input mining: `param_intel` → `parameter_intel` table ✅ (aggregator, no network);
  `js_intel` endpoints/params/secrets ✅; `access_control`/`vuln_research` 🟡.
- Materialization: path/query ✅; **body/JSON/XML/header/cookie/GraphQL ❌** (both engines).
- Context: `detect_context` ✅ (html/attr/js/url); JSON/GraphQL/header/cookie ❌.
- Baseline/normalization: diff ✅ but **no dynamic-field masking** → FPs.
- Validation: negative control ✅; candidate≠confirmed ✅; timing repeats ❌; OOB ❌.
- Evidence ✅; Finding generation: access ✅, vuln via Spec 30 🟡; Dedup 🟡 (idempotent link).

**Verified gaps → specs:** shared discovery/materialization/normalization = **Spec 37**;
auth body/GraphQL/multi-profile = **Spec 23**; injection blind/OOB/normalization = **Spec 24**;
business logic = **Spec 38**; cloud/storage = **Spec 39**; misconfig lifecycle = **Spec 40**.

## Dependency order (implement in this order)
1. **Spec 37** (keystone; blocks all) → 2. **Spec 23** → 3. **Spec 24** →
4. **Spec 40** (misconfig, small) → 5. **Spec 39** (cloud/storage) → 6. **Spec 38** (business logic).
(Existing 25–36 remain queued; 37–40 are the missing lifecycle/module specs. Numbering continues
from 25 per instruction; 37+ chosen to avoid renumbering/overwriting existing 25–36.)

## Progress

- **Spec 23 — Authorization Testing and IDOR/BOLA Analysis** — IMPLEMENTED (v1)
  - Core engine + Spec 37 integration: discovery fallback, body/JSON/XML/form/header/cookie/
    GraphQL materialization, multi-profile, normalization, nested ownership, candidate_key dedupe,
    destructive opt-in. `tests/test_access_control.py` (16). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Next: Spec 24.

- **Spec 24 — Injection Testing Framework** — IMPLEMENTED (v1)
  - Engine + nosql/ldap + Spec 37 integration: `audit_discovered`, `input_location`
    (query/path/JSON/XML/form/header/cookie), time-based blind SQLi (calibrated + repeated),
    OOB opt-in, normalization, candidate_key. `tests/test_vuln_research.py` (16). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Next: Spec 40.

- **Spec 37 — Vulnerability Testing Lifecycle & Shared Discovery/Materialization Standard** — IMPLEMENTED (v1)
  - `scanner/platform/vuln_lifecycle.py`: discovery, materialization, context, normalization,
    validation standard, correlation. `tests/test_vuln_lifecycle.py` (6). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Consumed by 23/24 next.

- **Spec 38 — Business Logic Testing (Human-Assisted)** — IMPLEMENTED (v1)
  - `scanner/platform/vuln/business_logic.py`: `BusinessLogicEngine` — template
    discovery from discovered parameters, baseline-vs-tampered replay with
    assertion evaluation, negative control + differential, state-changing opt-in.
    `tests/test_cloud_business_logic.py` (3). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Wired to Detection page (`logic` engine).

- **Spec 39 — Cloud & Storage Exposure Testing** — IMPLEMENTED (v1)
  - `scanner/platform/vuln/cloud_storage.py`: `CloudStorageEngine` — passive
    discovery from JS endpoints/secrets/intel, egress+scope guard, public-listing
    detection with negative control + differential, metadata-host block.
    `tests/test_cloud_business_logic.py` (2). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Wired to Detection page (`cloud` engine).

- **Spec 30 — Vulnerability Validation Engine** — IMPLEMENTED (v1, spec 12)
  - `scanner/platform/vuln/validation.py`: `ValidationEngine` — reproduction,
    request replay, response comparison, confidence scoring, false-positive
    reduction, duplicate detection, promotion to confirmed findings.
  - Wired: `GET /gui/validate`, `POST /gui/validate/run` (per-candidate), and
    the Validation page. Referenced by 23/24/37.
  - Status: **IMPLEMENTED (v1)**.

- **Spec 26 — SSRF Detection and Validation** — IMPLEMENTED (v1)
  - `scanner/platform/vuln/ssrf.py`: `SSRFEngine` — URL-param discovery,
    canary substitution, scope/egress + metadata-host guards, out-of-band
    callback confirmation with benign negative control.
    `tests/test_ssrf.py` (4). ruff clean.
  - Status: **IMPLEMENTED (v1)**. Wired to Detection page (`ssrf` engine).

- **Spec 40 — Security Misconfiguration Lifecycle Integration** — IMPLEMENTED (commit `0f57d4c`).

## GUI integration (desktop app)

The React/Vite GUI now calls existing backend services directly (same-origin
REST + background jobs); the CLI remains the backend reference. Detection and
scanning engines are wired to the UI:

- **Detection page** (`/security/detection`) runs `VulnResearchEngine`
  (injection), `AccessTestingEngine` (IDOR/BOLA), `ApiTestingEngine`,
  `AuthSecurityEngine` (JWT), `CloudStorageEngine` (cloud/storage), and
  `BusinessLogicEngine` (logic templates), and shows live Findings +
  Vulnerability Candidates.
- Dedicated pages: Tasks, Workers, API Keys, Analytics, Fingerprints,
  Validation, Quality, Claims, Knowledge Base, Reports, History.
- Real config (Settings schema), reports, live activity log dock with job
  progress, and program-scoped data throughout.

- **Spec 25 — Cross Site Scripting Detection** — IMPLEMENTED (v1)
  - `vuln_research.py` (XSS reflection/context) + `validation.py` (reproduction,
    scoring). Wired to Detection page (`vuln` engine, `xss` class).
- **Spec 27 — Advanced API Security Testing** — IMPLEMENTED (v1)
  - `api_testing.py`: `ApiTestingEngine` discover/run_tests. Wired to Detection
    page (`api` engine).
- **Spec 28 — Business Logic Testing Assistance** — superseded by Spec 38 (history).
- **Spec 29 — Attack Path Intelligence Enhancement** — IMPLEMENTED (v1)
  - `scanner/platform/intel/attack_path.py`: `AttackPathEngine` correlates
    findings/candidates into a ranked path graph. `tests/test_attack_path_workflow.py`.
    Wired: `GET /gui/attackpath` + Attack Paths page.
- **Spec 30 — Vulnerability Validation Engine** — IMPLEMENTED (v1, spec 12)
  - `validation.py`; wired to Validation page and `POST /gui/validate/run`.
- **Spec 31 — Evidence Quality Enhancement** — IMPLEMENTED (v1)
  - `evidence.py`: `EvidenceStore` (add/list/show/verify/export). Wired:
    `GET /gui/evidence`, `GET /gui/evidence/{id}` + Evidence page.
- **Spec 32 — Professional Security Findings** — IMPLEMENTED (v1)
  - `quality.py`: `SecurityQualityAudit`. Wired: `GET /gui/quality` + Quality page.
- **Spec 33 — False Positive Reduction** — IMPLEMENTED (v1)
  - `accuracy.py` (`AccuracyScorer`) + `quality.py` controls. Wired:
    `GET /gui/accuracy` + Quality page controls panel.
- **Spec 34 — Security Testing Workflow Integration** — IMPLEMENTED (v1)
  - `scanner/platform/vuln/workflow.py`: `WorkflowEngine` (recon→detect→validate→
    report) as a background job. Wired: `POST /gui/workflow/run` + Detection page
    "Run Full Workflow".
- **Spec 35 — Advanced Reporting Improvements** — IMPLEMENTED (v1)
  - `reporting/report.py`, `reporting.py`, `web.py`. Wired: Reports page +
    `/gui/reports`, `/gui/reports/generate`.
- **Spec 36 — Testing and Validation Framework** — IMPLEMENTED (v1)
  - `tests/` (unit + MockTransport) covering engines and GUI proxies.