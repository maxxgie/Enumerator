# SPEC 38 — Business Logic Testing (Human-Assisted)

- **Specification number:** 38
- **Feature name:** Business Logic Testing (Human-Assisted)
- **Status:** DRAFT
- **Dependencies:** Spec 37 (discovery/materialization/normalization/validation). Reuses
  `AccessTestingEngine` profiles, `ValidationEngine`, DB evidence/finding APIs, `tasks`/scheduler.
- **Objective:** Provide a **human-assisted** business-logic testing workflow that models
  multi-step application behaviors (price/quantity tampering, coupon abuse, workflow step
  skipping, race conditions, limit bypass) as controlled, evidence-backed scenarios — without
  pretending every business rule can be auto-understood.
- **Why human-assisted:** Business rules are app-specific; the platform supplies candidate
  discovery, request replay, differential evidence, and finding generation; the analyst defines
  the rule and the "expected vs actual" assertion.

## Verified current state
- No business-logic engine exists (grep confirmed). `api_testing` covers idor/bola/ratelimit/
  sensitive/massassign/graphql; `access_control` covers authz. Business logic is the gap.

## Expected functionality
- **Scenario model:** analyst defines a scenario = ordered steps (method/url/param/body/expected),
  a tamper point, and an assertion (e.g. `total == sum(items)`, `status transitions allowed`).
- **Candidate discovery (auto):** from Spec 37, surface endpoints with numeric/price/quantity/
  coupon/limit params and multi-step flows (from crawl forms/JS) as scenario templates.
- **Controlled replay:** execute steps with one profile; apply tamper at the defined point;
  capture baseline (untampered) vs tampered; normalize; diff.
- **Validation:** candidate only if assertion violated AND negative control (untampered) holds;
  optional `ValidationEngine` confirmation.
- **Evidence + finding:** request/response per step, assertion result, tamper diff, timestamps.
- **Safety:** default read-only; state-changing scenarios require explicit opt-in + controlled
  accounts; destructive-action safeguards; rate limits.

## Inputs
- Scenario definitions (YAML/JSON via CLI), Spec 37 candidates, auth profiles, scope rules.

## Outputs
- Scenario run records, candidates, findings (business-logic class) with evidence.

## Data collected
- Steps, tamper point, baseline/tampered normalized responses, assertion result, provenance.

## Evidence requirements
- Full step transcript (redacted), assertion, diff, negative control, timestamp.

## Integrations
- Spec 37, `ValidationEngine`, `access` profiles, `tasks`/scheduler, `findings`/`report`.

## Safety requirements
- Explicit opt-in for state-changing; controlled accounts; no destructive ops without approval.

## Error handling
- Missing steps/assertion ⇒ `skipped` with reason; ambiguous ⇒ `needs_manual`.

## Performance considerations
- Bounded steps/replays; per-scenario budget; lazy candidates.

## Test cases
- Price-tamper scenario candidate + negative control; coupon-limit bypass; step-skip;
  state-changing blocked without opt-in; evidence + finding; dedupe.

## Acceptance criteria
- Analyst can define and run a scenario that discovers a real logic flaw with evidence;
  candidate≠confirmed; tests pass; ruff clean.

## Implementation status
- Not started.