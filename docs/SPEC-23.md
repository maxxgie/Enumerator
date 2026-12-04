# SPEC 23 — Authorization Testing and IDOR/BOLA Analysis

- **Specification number:** 23
- **Feature name:** Authorization Testing and IDOR/BOLA Analysis
- **Status:** IMPLEMENTED (v1) — core engine + Spec 37 integration shipped.
- **Dependencies:** Spec 37 (discovery, materialization, normalization, validation standard);
  Spec 30 (validation/finding promotion). Reuses `AccessTestingEngine`, `Database` access/
  permission/evidence APIs, `create_finding_from_candidate`, `access` CLI, crawler/API/JS
  discovery outputs.
- **Objective:** Evolve the existing access-control differential testing into a complete,
  evidence-backed authorization testing capability that **discovers its own candidates** and
  detects IDOR, BOLA, broken function/object-level authorization, horizontal and vertical
  privilege escalation, and object-ownership violations, promoting confirmed candidates into
  professional findings.
- **Security problem being solved:** BOLA/IDOR, broken function-level authorization, horizontal
  and vertical privilege escalation, and missing object-ownership checks that expose or mutate
  other users' objects.

## Verified current state (preserve)
- `AccessTestingEngine` kinds `{horizontal,vertical,idor,bola}` (`access_control.py:26`);
  two-profile differential + negative evidence (`_candidate` 322-346); permission matrix
  (`_matrix` 308-320, `upsert_permission_map`); ownership check (`_ownership` 396-415,
  `_owner_id` 68-81); candidate→finding promotion (`promote_candidates` 505-551, idempotent
  via `promoted_finding_id`); destructive-method block (232-240,459-463); scope/egress guards
  (120-131); `authorized` gate (423-426). Tests in `tests/test_access_control.py` assert real
  detection (horizontal/vertical/IDOR/ownership/promotion).

## Verified gaps (this spec closes)
1. **Discovery is inherited only** — iterates `db.list_api_endpoints` (443); no mining of
   object IDs from crawler/JS/param-intel/bodies. → Spec 37 `CandidateDiscovery`.
2. **Body-based IDOR missed** — `_materialize_url` (151-170) handles path/query only; JSON/POST
   body object IDs (common REST/GraphQL BOLA) untested. → Spec 37 `RequestMaterializer`.
3. **Only two profiles** (`profiles[:2]`, 362) — insufficient for multi-tenant/role matrices.
4. **Ownership shallow** — `_owner_id` top-level JSON only; misses nested/GraphQL/encoded IDs.
5. **Write-side IDOR untested** — destructive methods blocked (impact gap); needs explicit
   opt-in path with controlled accounts.
6. **No dynamic-field normalization** — body-hash diff (325) fires on volatile fields → FPs.
7. **GraphQL not covered** — no operation/variable materialization here (api_testing has some).

## Expected functionality (target)
- Auto-discover authorization candidates from Spec 37 (params, path IDs, JSON bodies, forms,
  headers, cookies, GraphQL operations/variables).
- Materialize and test: URL params, path identifiers, JSON bodies, forms, headers, cookies,
  GraphQL operations — with ≥2 (configurable N) authenticated profiles and role comparisons.
- Horizontal + vertical escalation; IDOR/BOLA; broken object/function-level auth.
- Ownership validation across nested/JSON/GraphQL; distinguish genuine unauthorized access from
  ordinary response differences via normalization + negative controls.
- Permission matrix per role×method; evidence-backed `candidate` classification; promotion of
  validated candidates into professional findings.
- Default safe read-only; state-changing tests require explicit authorization + controlled
  accounts + destructive-action safeguards.

## Inputs
- Spec 37 candidate streams; ≥2 encrypted auth profiles; scope rules; `access.*` config.

## Outputs
- Access test records with normalized request/response evidence, permission map rows,
  candidate classifications, and findings.

## Data collected
- Method/url/profile/role/object_id, status/headers/normalized body hash/size, response diff,
  ownership fields, normalization mask, timestamps, provenance.

## Findings generated
- BOLA/IDOR, broken access control (horizontal), vertical privilege escalation, ownership
  violation — each with severity, confidence, endpoint, evidence.

## Evidence requirements
- Redacted request/response pairs, normalized differential, matrix, ownership comparison,
  negative-control result, timestamp; linked to finding.

## Integration requirements
- Spec 37 services; existing `AccessTestingEngine`, DB, `create_finding_from_candidate`,
  `access` CLI; no new transport.

## Safety requirements
- Preserve scope/egress/destructive-method/rate controls; explicit opt-in for state-changing
  tests; protect test accounts; redact evidence.

## Error handling
- Missing profiles/objects ⇒ `skipped`/`negative` with reason; never fabricate.

## Performance considerations
- Lazy candidate streams, bounded limits, per-request delay, cached baselines.

## Test cases
- Body/JSON IDOR candidate (new); header/cookie IDOR; GraphQL variable IDOR; multi-profile
  vertical matrix; normalized diff ignores volatile fields; ownership nested JSON;
  destructive opt-in only; dedupe; promotion idempotency.

## Acceptance criteria
- Discovers candidates with no manual endpoint/param input; covers body/header/cookie/GraphQL;
  distinguishes unauthorized access from ordinary diffs; tests pass; ruff clean.

## Implementation status
- **IMPLEMENTED (v1)** in `scanner/platform/access_control.py`:
  - Consumes Spec 37: `CandidateDiscovery` fallback when no stored endpoints; `RequestMaterializer`
    for query/path/JSON/XML/form/header/cookie; GraphQL `variables.id` materialization.
  - Multi-profile (`access.max_profiles`, default 2) with `_candidate_multi` across all pairs.
  - `ResponseNormalizer` masks volatile fields before `_response_diff`/ownership.
  - Nested/list ownership via recursive `_owner_id`.
  - `candidate_key` (FindingCorrelation) recorded for dedupe.
  - Destructive methods blocked by default; `access.state_changing=true` opts in; GraphQL reads exempt.
- Tests: `tests/test_access_control.py` (16) incl. JSON/header/GraphQL IDOR, multi-profile,
  normalization, nested ownership, opt-in. ruff clean; related suites 35 passed.