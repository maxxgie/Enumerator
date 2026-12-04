# SPEC 40 — Security Misconfiguration Lifecycle Integration

- **Specification number:** 40
- **Feature name:** Security Misconfiguration Lifecycle Integration
- **Status:** IMPLEMENTED
- **Dependencies:** Spec 37 (discovery/normalization/validation). Reuses existing
  `scanner/security/modules.py::MisconfigChecks` (+ Auth/Authz/Disclosure/Headers/TLS/CSP/CORS)
  and DB evidence/finding APIs.
- **Objective:** Bring the existing passive misconfiguration checks into the shared
  vulnerability-testing lifecycle so they discover candidates from real attack surface, normalize
  responses, use negative controls, and emit standardized evidence-backed findings — without
  duplicating the existing checks.
- **Why:** `MisconfigChecks` (`modules.py:116`) probes fixed sensitive paths and flags issues, but
  is not integrated with Spec 37 discovery/normalization and does not use negative controls.

## Verified current state (preserve)
- `MisconfigChecks` probes `/.git/config,/.env,/backup.zip,/debug,/phpinfo.php,/server-status,
  /.DS_Store` (`modules.py:119-120`), flags 200+content (127-132), directory listing (134-138),
  unsafe `Allow` methods (139-148); sibling modules for auth/authz/disclosure/headers/tls/csp/
  cors (52-301). Emits evidence/findings.

## Expected functionality
- **Discovery integration:** use Spec 37 `iter_endpoints`/crawl URLs to target checks at real
  paths (not only fixed list) where applicable.
- **Normalization + baseline:** normalized diff vs baseline; negative control (random path) to
  suppress soft-404 FPs.
- **Validation standard:** candidate only with differential + negative control; no auto-promote.
- **Evidence + finding:** standardized evidence (request/response, mask, negative control).
- **Safety:** read-only GETs; scope/egress guarded; rate limits.

## Inputs
- Spec 37 candidates, scope rules, `security.*` config.

## Outputs
- Misconfig candidates/findings with standardized evidence.

## Data collected
- Path, status/headers/normalized body, negative-control result, provenance.

## Evidence requirements
- Redacted request/response, differential, negative control, timestamp.

## Integrations
- Spec 37, `security/modules.py`, DB evidence/finding APIs, `scan`/`security` CLI.

## Safety requirements
- Read-only; scope/egress; rate limits.

## Error handling
- Soft-404/ambiguous ⇒ `needs_manual`; never fabricate.

## Performance considerations
- Bounded paths, cached baselines, lazy candidates.

## Test cases
- `.env` exposure candidate vs 404 baseline; soft-404 negative control; directory listing;
  unsafe Allow; evidence + finding; dedupe.

## Acceptance criteria
- Misconfig checks consume discovery, normalize, use negative controls, emit standard evidence;
  tests pass; ruff clean.

## Implementation status
- **IMPLEMENTED** in `scanner/security/modules.py::MisconfigLifecycle` (lines ~157-450).
- New module `misconfig-lifecycle` registered in `SecurityEngine` with special handling.
- CLI command available: `python -m scanner.main scan security misconfig-lifecycle`
- Tests in `tests/test_misconfig_lifecycle.py` (12 tests, all passing).
- Ruff clean.