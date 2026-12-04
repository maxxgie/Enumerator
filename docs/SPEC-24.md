# SPEC 24 — Injection Testing Framework

- **Specification number:** 24
- **Feature name:** Injection Testing Framework
- **Status:** IMPLEMENTED (v1) — engine + discovery + time-blind + normalization shipped.
- **Dependencies:** Spec 37 (discovery, materialization, normalization, validation standard);
  Spec 30 (validation). Reuses `VulnResearchEngine`, `EgressGuard`/`ScopeGuard`, DB vuln APIs.
- **Objective:** Provide a modular, evidence-driven injection framework covering SQL, NoSQL,
  command, SSTI, LDAP, XXE that **discovers its own injection points**, uses context-aware
  payloads, calibrated time-based blind SQLi, opt-in validated OOB, repeated measurements, and
  dynamic-response normalization — with low false-positive rates. Non-destructive by default.
- **Security problem being solved:** SQL/NoSQL/LDAP/command/SSTI/XXE injection across query,
  path, body, header, cookie, and GraphQL inputs.

## Verified current state (preserve)
- `VulnResearchEngine` classes `{xss,sqli,nosql,ssti,ldap,ssrf,redirect,upload,traversal}`
  +`{command,xxe}` (`vuln_research.py:30-33`); evidence + mandatory negative control
  (399-408,415-418); egress/scope guard (151-162); `max_requests` budget (371,385);
  `_build_request` urlencoded query/body (296-318); `detect_context` (92-110);
  `audit()` multi-class (462-474); nosql/ldap payloads (203-218). Tests assert real detection.

## Verified gaps (this spec closes)
1. **No injection-point discovery** — `scan()` requires `location` (365-366); `--location
   required=True`. → Spec 37 `CandidateDiscovery` (params from all sources).
2. **No time-based blind SQLi** — `SLEEP(0)` is a no-op (191-192); no baseline/repeats.
3. **No validated OOB** — only SSRF collaborator if configured (230-231); no OOB workflow.
4. **NoSQL/LDAP false positives** — marker reflection via generic branch (348-353); reflected
   marker ≠ injection.
5. **Limited input coverage** — urlencoded body only; no JSON/XML/header/cookie/GraphQL.
6. **Insufficient normalization** — volatile fields not masked → FPs.
7. **Limited context-aware payloads / no WAF-aware (non-evasive) selection.**

## Expected functionality (target)
- Auto-discover injection candidates (query/path params, urlencoded forms, JSON/XML bodies,
  headers, cookies, GraphQL args/variables) via Spec 37.
- Context-aware payload selection per class and input location.
- SQLi: error-based, boolean-based, **calibrated time-based** (bounded delay, baseline
  measurement, repeated observations, request budget).
- NoSQL/LDAP/command/SSTI/XXE validation with **positive differential + negative control**;
  reflected marker alone is never sufficient.
- OOB testing **opt-in only**, requires explicitly configured authorized callback infra; no
  uncontrolled external interactions.
- Dynamic-response normalization; repeated timing measurements; evidence + FP reduction.

## Inputs
- Spec 37 candidate streams; scope rules; `vuln.*` config (payload_level, max_requests,
  new `time_blind`, `oob` blocks).

## Outputs
- Per-candidate injection results with evidence; vuln candidates; (via Spec 30) findings.

## Data collected
- Payload id/class/context, baseline + probe (raw+normalized), timing samples, negative-control
  result, OOB callback records (if opted in), provenance.

## Findings generated
- SQLi (error/boolean/time), NoSQLi, LDAPi, command, SSTI, XXE — with severity/confidence.

## Evidence requirements
- Redacted request/response, timing table, normalization mask, negative control, OOB evidence;
  linked to candidate/finding.

## Integration requirements
- Spec 37 services; `VulnResearchEngine`; DB vuln APIs; `vuln` CLI; no new transport.

## Safety requirements
- Preserve scope/egress/rate controls; non-destructive default; time-blind bounded + repeated;
  OOB opt-in + authorized callback only; no stealth/WAF-evasion/destructive execution.

## Error handling
- Discovery/OOB misconfig ⇒ skip with reason; timing noise ⇒ `needs_manual`; never fabricate.

## Performance considerations
- Bounded payloads/requests, timing sample caps, lazy candidates, cached baselines.

## Test cases
- Time-based blind SQLi detection with repeats + baseline (mock transport, deterministic clock);
  NoSQL/LDAP true-positive vs reflected-marker false-positive; JSON/header/cookie/GraphQL
  injection point; OOB disabled by default; normalization ignores volatile fields; negative
  control downgrade; dedupe.

## Acceptance criteria
- Discovers injection points with no manual input; time-blind calibrated + repeated; marker
  reflection never promotes; OOB opt-in only; tests pass; ruff clean.

## Implementation status
- **IMPLEMENTED (v1)** in `scanner/platform/vuln_research.py`:
  - Consumes Spec 37: `CandidateDiscovery` via `audit_discovered()`; `RequestMaterializer`
    for query/path/JSON/XML/form/header/cookie (`input_location`); `ResponseNormalizer`
    before diff; `ValidationStandard` for candidate/needs_manual; `FindingCorrelation.candidate_key`.
  - Calibrated time-based blind SQLi: `sqli_time` payload with `time_delay`, baseline-relative
    threshold `time_threshold`, repeated measurements `time_repeats` with `reproducible` flag.
  - OOB opt-in: `oob_enabled` + `oob_callback` config; evidence records enabled/disabled; no
    uncontrolled external interaction.
  - NoSQL/LDAP still require differential + negative control (marker reflection alone insufficient).
- CLI: `vuln inject [--discover] [--input-location]`, `vuln discover`.
- Tests: `tests/test_vuln_research.py` (16) incl. time-blind candidate, non-reproducible downgrade,
  discovery. ruff clean; related suites 38 passed.