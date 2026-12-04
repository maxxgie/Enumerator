# SPEC 37 — Vulnerability Testing Lifecycle & Shared Discovery/Materialization Standard

- **Specification number:** 37
- **Feature name:** Vulnerability Testing Lifecycle & Shared Discovery/Materialization Standard
- **Status:** IMPLEMENTED (v1) — shared services shipped; blocks Spec 23/24/38/39/40.
- **Dependencies:** Spec 22 (existing platform). Reuses `parameter_intel`, `api_endpoints`,
  `api_graphql`, `endpoints`, `js_endpoints`, `js_secrets`, `crawl_urls`, `crawl_params`,
  `crawl_forms` tables and their `Database` read methods. No schema change required in v1
  (a `request_materializations` and `response_baselines` table may be added additively).
- **Objective:** Give every vulnerability-testing module one shared, reusable implementation
  of lifecycle stages 1–4 and 6–7 (discovery, input mining, request materialization,
  context analysis, baseline/normalization, validation standard) so no module has to be
  manually fed endpoints/parameters and no module re-implements normalization or
  differential logic. This is the keystone that converts the platform from
  "attack-surface mapping" into "integrated discovery + validation."

## Problem (verified in code)
- `vuln_research.scan()` requires a caller-supplied `location` (`vuln_research.py:365-366`);
  `vuln inject`/`vuln scan` expose `--location required=True` (`main.py:1861`). No mining.
- `access_control.run_tests()` iterates stored `db.list_api_endpoints` (`access_control.py:443`)
  but `_materialize_url` only substitutes path/query (`access_control.py:151-170`); body/JSON/
  header/cookie/GraphQL inputs are never materialized.
- `_response_diff` (`api_testing.py:133-152`) reports `fields_changed` with **no dynamic-field
  normalization** → timestamps/nonces/CSRF tokens register as changes → false positives.
- No shared candidate-discovery service exists; each engine is manual or partially self-fed.

## Expected functionality (shared services)
1. **Candidate discovery service** `CandidateDiscovery`:
   - `iter_parameters(program_id)` → merges `list_parameter_intel` (risk-ranked),
     `list_crawl_params`, `list_parameters`, `list_js_endpoints` params, `list_api_endpoints`
     params, `list_crawl_urls` query/POST bodies. Deduped by (host, path, method, name, source).
   - `iter_endpoints(program_id)` → unions `list_api_endpoints`, `list_endpoints`,
     `list_js_endpoints`, `list_crawl_urls` (+ `list_api_graphql` operations).
   - `iter_object_ids(program_id)` → names matching `ID_PARAM_RE`/`PATH_ID_RE` plus values
     mined from stored JSON bodies/params (UUID/numeric/opaque).
   - Every candidate carries provenance (`source_table`, `source_id`) for evidence.
2. **Request materialization service** `RequestMaterializer`:
   - Locations: query, path `{placeholder}`, URL-encoded form body, JSON body (nested key
     substitution), XML body, headers, cookies, GraphQL `variables`/`query` arguments.
   - `materialize(endpoint, param, value, profile)` → (method, url, headers, body) with
     per-profile auth (cookies/storage state) already supported by `access_control._load_profile`.
   - Non-destructive by default; destructive methods gated (see Safety).
3. **Context analysis service** `ContextAnalyzer`:
   - Content-Type, encoding, reflection context (`detect_context` reused), GraphQL vs REST,
     expected-status model. Extends `detect_context` (`vuln_research.py:92-110`) with
     JSON/GraphQL/header/cookie awareness.
4. **Baseline & normalization service** `ResponseNormalizer`:
   - `normalize(response)` masks volatile fields (timestamps, nonces, CSRF tokens, request IDs,
     pagination cursors, `Date`/`Set-Cookie`/`Server` headers) using configurable key
     patterns + value-shape heuristics; reused by `_response_diff` and all engines.
   - `baseline(method, url, profile)` captures and stores a baseline per (endpoint, profile).
5. **Validation standard** `ValidationStandard`:
   - A candidate is `candidate` only if: differential vs baseline AND negative control clean
     AND (for timing) repeated-measurement threshold met. `candidate` never auto-promotes;
     promotion requires `ValidationEngine` confirmation (Spec 30) or explicit `promote`.
   - Confidence rubric: `high` (ownership/OOB/positive-control confirmed), `medium`
     (reproducible differential), `low` (single differential / negative control fired).
6. **Correlation/dedupe service** `FindingCorrelation`:
   - Deterministic fingerprint = (program, class, normalized location, param, method).
   - Reuses idempotent `link_finding` (`db.py:5491`) and `promoted_finding_id` flag
     (`access_control.py:516`); adds a `candidate_key` uniqueness check before insert.

## Inputs
- Existing DB tables listed above; scope rules (`list_scope_rules`); auth profiles
  (`list_auth_profiles`); config (`vuln.*`, `access.*`, new `discovery.*`).

## Outputs
- Normalized candidate streams, materialized requests, normalized responses/baselines,
  and a `candidate_key` on every vuln/access candidate for dedupe.

## Data collected
- Provenance per candidate; materialized request templates (redacted); normalized baseline
  and probe responses; normalization mask report (which fields were masked).

## Evidence requirements
- Evidence must record: raw + normalized request/response, normalization mask, baseline id,
  negative-control result, provenance. Redaction via existing `_redact_text`/`_redact_headers`.

## Integrations
- `crawler`, `js_intel`, `param_intel`, `api_testing`, `crawl/`, `security.py` (EgressGuard),
  `db.py`. Consumed by Spec 23/24/38/39/40 engines.

## Safety requirements
- Inherit `EgressGuard`/`ScopeGuard`; stop on scope failure; default read-only; destructive
  methods require explicit opt-in + controlled accounts; rate/request budgets honored;
  no uncontrolled OOB (OOB only via configured callback infra, Spec 24).

## Error handling
- Discovery/mine/materialize failures degrade to "no candidates for source X" with a recorded
  reason; never fabricate candidates. Normalization is best-effort and reports unknowns.

## Performance considerations
- Candidate streams are lazy + `limit`-bounded; normalization is O(fields); baselines cached
  per (endpoint, profile) with TTL; discovery reuses indexes on existing tables.

## Test cases
- Discovery merges all sources and dedupes (unit, seeded DB).
- Materializer produces correct query/path/JSON/XML/header/cookie/GraphQL requests (unit).
- Normalizer masks timestamps/nonces and leaves stable fields (unit, golden).
- Validation standard: candidate≠confirmed; negative-control firing ⇒ `needs_manual`.
- Dedupe: same candidate twice ⇒ one row.

## Acceptance criteria
- A module can obtain testable candidates with **no manual endpoint/param input**.
- `_response_diff` no longer flags masked volatile fields.
- All consuming specs pass their tests; ruff clean; full suite green.

## Implementation status
- **IMPLEMENTED (v1)** in `scanner/platform/vuln_lifecycle.py`: `CandidateDiscovery`
  (iter_parameters/iter_endpoints/iter_object_ids), `RequestMaterializer`
  (query/path/json/xml/form/header/cookie), `ContextAnalyzer`, `ResponseNormalizer`
  (volatile masking), `ValidationStandard`, `FindingCorrelation`, `LifecycleContext`.
- Tests: `tests/test_vuln_lifecycle.py` (6) — discovery merge/dedupe, object-id detection,
  materialization, normalization, validation standard, correlation key. ruff clean.
- Not yet consumed by Spec 23/24 engines (that is the next spec's work).