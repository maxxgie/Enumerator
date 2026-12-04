# SPEC 39 — Cloud & Storage Exposure Testing

- **Specification number:** 39
- **Feature name:** Cloud & Storage Exposure Testing
- **Status:** DRAFT
- **Dependencies:** Spec 37 (discovery/normalization/validation); `EgressGuard`; existing
  `cloud`/`storage` CLI menu labels (currently no engine). Reuses DB evidence/finding APIs.
- **Objective:** Add a passive-first cloud/storage exposure testing capability that consumes
  existing discovery intelligence (JS secrets, endpoints, asset intel) to identify exposed
  buckets, blobs, object stores, and cloud metadata/credential leaks — with evidence and low
  false positives — without uncontrolled external interaction.
- **Why:** `cloud`/`storage` exist only as CLI/GUI labels; no engine. `js_secrets`
  (`db.py:5056`) and `asset_intel` already hold candidate material.

## Verified current state
- No cloud/storage vuln engine (grep confirmed). Candidate sources exist: `list_js_secrets`,
  `list_js_endpoints`, `asset_intel`, `intel`.

## Expected functionality
- **Discovery/mining (auto):** from Spec 37 + `list_js_secrets` (aws/gcp/azure/stripe/jwt keys),
  `list_js_endpoints` (storage hostnames), asset intel — derive candidate bucket/blob endpoints.
- **Passive checks:** DNS/HTTP existence, public-listing detection, CORS/ACL misconfig signals,
  metadata-endpoint reachability — all scope/egress guarded; **no credential use, no writes**.
- **Validation:** candidate only with differential evidence (e.g. public listing vs 403 baseline)
  + negative control; OOB not used.
- **Evidence + finding:** redacted request/response, exposure type, provenance.
- **Safety:** read-only; egress guard blocks internal/metadata IPs; no uncontrolled external
  interaction; rate limits.

## Inputs
- Spec 37 candidates, `list_js_secrets`, `list_js_endpoints`, asset intel, scope rules.

## Outputs
- Exposure candidates, findings (cloud/storage class) with evidence.

## Data collected
- Candidate endpoint, check type, status/headers/normalized body, provenance.

## Evidence requirements
- Redacted request/response, differential vs baseline, negative control, timestamp.

## Integrations
- Spec 37, `security.py` EgressGuard, DB evidence/finding APIs, `cloud`/`storage` CLI.

## Safety requirements
- Read-only; egress guard (block private/metadata); no credential use; rate limits.

## Error handling
- Unreachable/ambiguous ⇒ `needs_manual`; never fabricate a public bucket.

## Performance considerations
- Bounded candidates, cached baselines, lazy streams.

## Test cases
- Public-listing candidate vs 403 baseline; metadata IP blocked; JS-secret-derived candidate;
  negative control; evidence + finding; dedupe.

## Acceptance criteria
- Discovers storage/cloud exposures from existing intel with evidence; read-only; tests pass.

## Implementation status
- Not started.