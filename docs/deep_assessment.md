# Deep Assessment Engine (Trust Boundaries & Application Flows)

## Overview

`DeepAssessmentEngine` (`scanner/platform/vuln/deep_assessment.py`) is an
offline reasoning layer over stored endpoint profiles
(`scanner/platform/vuln/application_understanding.py`). It sends no
requests and creates no findings. It classifies every understood
parameter by where it crosses a trust boundary, infers candidate
multi-step application flows, and persists hypotheses plus
explainable decisions for the existing planner/executors.

Design principles (original methodology, informed by standard web
application assessment practice):

1. **Every client-supplied value crosses a trust boundary.** What
   matters is the value's source channel (visible form field, hidden
   field, cookie, header, path segment, opaque encoded blob), the
   server-side decision it can influence (authorization, pricing,
   identity binding, filesystem lookup, rendering, redirect), and the
   defence the server is expected to apply (recompute, re-check
   ownership, sign, confine, re-validate). A value that merely looks
   server-issued (hidden field, cookie, encoded blob) is still
   client-controlled: those locations are classified
   `client_unverified`.
2. **Encoding is layered.** Routing, framework decoding and filesystem
   layers can interpret the same percent-encoded string differently.
   Path-like parameters are therefore a canonicalisation signal worth
   a differential hypothesis.
3. **Applications are state machines.** Multi-step flows have ordering
   constraints. When a terminal step (pay/confirm/finish-shaped) is
   inferred from shared identifiers and carries no sequence-binding
   token, "skip/reorder a step" is a candidate hypothesis.

## Capabilities

- **Trust-boundary model** — `analyse_parameter` returns
  `source_trust` (`client` / `client_unverified` /
  `session_bound_expected`), `sink`, `expected_defence`, `risk_points`
  and human-readable `signals`. `analyse_profile` aggregates a whole
  endpoint, including profile-level sinks for sensitive classifications
  (file upload, authentication, password reset, GraphQL, websocket).
- **Boundary hypotheses** — `boundary_hypotheses` emits
  `client_side_control_reliance`, `opaque_client_state`,
  `canonicalization_boundary` and `workflow_state_trust`, in the same
  shape as `hypotheses.generate_hypotheses` output.
- **Flow inference** — `infer_flows` groups endpoints by host and
  links them to terminal steps via shared parameter names or path
  prefixes. Flows are explicitly **inferred, never observed**: every
  flow carries a `verification` block (`status: inferred_only`,
  required probe, sequence-binding observation), and
  `flow_hypotheses` emits `workflow_state_skip` with priority reduced
  when a sequence-binding token is present.
- **Persistence** — `DeepAssessmentEngine.run(record=True)` upserts
  hypotheses into the shared hypothesis store, records
  `boundary_analysis` decisions in the reasoning ledger, annotates
  stored profiles in place (`trust_boundary` inside the existing
  params JSON — no schema change), and enqueues classification-aware
  re-crawl tasks for sensitive endpoints (see below). Re-runs are idempotent.
- **Boundary queries** — `Database.list_trust_boundaries(program_id,
  sink=..., source_trust=..., limit=...)` returns risk-sorted boundary
  rows from stored annotations (deriving on the fly for
  un-annotated profiles).
- **Summary read model** — `DeepAssessmentEngine.summary(...)` bundles
  run counts, boundary rows, inferred flows and persisted deep
  hypotheses for API/GUI/dashboard consumers.

## Planner integration

Hypotheses map onto existing executors in
`scanner/platform/vuln/hypotheses.py::_PLAN_MAP`, authorization gates
unchanged:

| Category | Steps |
|---|---|
| `client_side_control_reliance` | `business_logic/run_mass_assignment` (authorized) |
| `opaque_client_state` | `manual/opaque_state_review`, `mutation/param_value` (single-field tamper of the opaque/client-unverified parameter, cookie-aware), `business_logic/run_mass_assignment` (authorized) |
| `canonicalization_boundary` | `vuln_research/audit_discovered`, `mutation/encoding_mutation` (encoding-layer differential on the path-like parameter) |
| `workflow_state_trust` / `workflow_state_skip` | `business_logic/run` (authorized) |

`mutation` steps are executed by `MutationEngine`: GET/HEAD/OPTIONS
mutations are read-only by default; state-changing methods require
`authorized=True` and are otherwise reported blocked, never executed
over the gate.

## Wiring

- **Workflow**: `ModuleSpec("deep_assessment", ..., ["research"],
  deep_assessment)` in `scanner/workflow/workflows.py`. It is an
  automatic dependency of `execute_plans` and `role_matrix`, so any
  pipeline that plans or tests roles runs deep assessment first
  (unless already completed for the root). Included in the `full` CLI
  preset (`scanner/cli/catalog.py`).
- **CLI**: `research deep-assessment --program N [--record] [--limit N]`
  (dry-run unless `--record`).
- **Reasoner**: `AssessmentReasoner.assess()` surfaces a
  `deep_assessment` summary block alongside the adaptive block.
- **API**: `GET /api/intelligence/deep-assessment` and
  `GET|POST /intelligence/deep-assessment` (POST records and requires
  `scan:run`); filterable by `sink` / `source_trust`. Attack-surface
  `entry_points` ranking is included in `GET /api/intelligence/picture`.
- **GUI**: Intelligence → "Deep Assessment" tab (React) and the
  "Deep Assessment" Security workspace module (PyQt).
- **Dashboard**: `deep_assessment` page listing top trust boundaries;
  overview stats include `trust_boundaries`,
  `high_risk_boundaries` and `deep_hypotheses` counts.
- **Crawl re-queue**: on recorded runs, sensitive-classified or
  high-risk profiled endpoints are enqueued as `crawl_url` tasks on
  the `crawl` queue with classification-aware priority
  (`priority_for(url, classifications=...)`, inverted for the
  priority-descending task claim order), deduped against queued tasks
  and capped by `deep_requeue_limit` (default 200).
- **Reporting**: persisted hypotheses and boundary decisions appear in
  generated reports via the existing hypothesis/reasoning sections.

## Limitations

- Offline and profile-bound: endpoints without stored profiles are
  invisible; flows are inferred from identifiers/structure, never
  observed order (verification requires an authorized canary replay
  through `BusinessLogicEngine`).
- Trust annotations ride inside profile params JSON rather than a
  dedicated indexed table (deliberate: no schema migration); sink /
  source-trust filtering scans stored profiles in Python.
- Nothing here sends requests or creates findings: a boundary
  hypothesis only ranks where an authorized check is most likely to
  pay off.
