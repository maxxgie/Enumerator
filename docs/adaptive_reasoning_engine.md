# Adaptive Assessment Reasoning Engine

## Architecture changes

A single new service, `AdaptiveReasoningEngine`
(`scanner/platform/vuln/adaptive_reasoning.py`), layered over the
existing research stores — no second intelligence layer, no new
execution path, no network activity. One `run_cycle` performs:
observe (correlated context from endpoint profiles, hypotheses,
mutations, findings, learning, recommendations, auth observations) →
reason (validation staging + lifecycle/closure detection) →
prioritise (ranked next actions with factor breakdowns) → investigate
(hypothesis lifecycle transitions) → validate (unified stages) →
learn (idempotent normalised outcomes). Callers repeat cycles as new
evidence lands; execution stays with the existing engines and their
authorization/opt-in gates (planner steps keep `authorized_required`).

Wiring: workflow `ModuleSpec("adaptive", ..., ["research"],
adaptive_reasoning)` in `scanner/workflow/workflows.py` (persisting
only when `adaptive_record` is configured) and CLI commands
`research adaptive`, `research adaptive-chain`,
`research adaptive-decisions`. Exported from
`scanner/platform/vuln/__init__.py`.

## Intelligence improvements

- **Hypothesis lifecycle driver**: `set_hypothesis_status` previously
  had zero production callers. Hypotheses now advance
  open → investigating → validating → validated/confirmed from
  correlated evidence (behaviour-changing mutations, staged linked
  findings), and are rejected when the latest category outcome is a
  denial with no behaviour change. Every transition is explained.
- **Recommendation closure**: `set_recommendation_status` likewise was
  never called. Open recommendations now close when their finding
  stages validated/confirmed (or their endpoint hypothesis resolves)
  and dismiss when the finding stages false-positive.
- **Unified validation staging**: existing verdicts
  (validated/candidate/insufficient-evidence/false-positive-risk from
  `ResearchAssistant.validate_finding`) map to stages
  (observation/candidate/likely/validated/confirmed/false_positive),
  with stage history persisted in the decision ledger.
- **Shared assessment context**: `build_context()` aggregates
  profiles, hypotheses, mutations, findings, open recommendations,
  normalised learning and auth gaps into one per-program (or
  per-endpoint) view.

## New reasoning capabilities

- **Correlated prioritisation**: base priority + correlated evidence
  (behaviour-changing mutations at the endpoint), profile risk,
  in-motion bonus, cross-endpoint category recurrence, negative
  history, and historical learning — each with factor points and
  notes. Findings enter the same ranking via their validation score,
  so hypotheses and findings compete in one list.
- **Historical learning reuse (fixed)**: legacy learning subjects
  (`planner:<engine>:<kind>`, `monitoring:<type>`, flat category keys,
  `category:<cat>`) are canonicalised onto the keys consumers actually
  read (`canonical_adjustment_key`), so `TestPlanner` and the adaptive
  ranking finally receive the adjustments that were recorded but
  previously never matched. Recording is idempotent per
  (category, outcome, detail) and per (finding, verdict), ending the
  re-run saturation of calibration deltas.
- **Multi-stage chains**: `chain_for_url` orders an endpoint's
  hypotheses prerequisites-first (authn/authz → attack surface →
  privilege/business-logic workflow steps → disclosure) with explicit
  prerequisite links, reusing generated hypotheses incl. the existing
  business-logic workflow hypotheses (price tamper, workflow skip,
  double-submit, status tamper, mass assignment).
- **Explainability ledger**: every prioritisation, transition,
  staging and closure writes a `ReasoningDecision` (decision,
  confidence, rationale, evidence refs, rejected alternatives),
  inspectable via `research adaptive-decisions`.

## Performance considerations

All reasoning is over stored rows (bounded `list_*` queries, default
finding_limit=100 per cycle) — no requests, no crawling; a cycle is
O(stored hypotheses + findings) with per-finding validation reusing
`ResearchAssistant`'s existing bounded evidence/mutation lookups
(50 each). Idempotent learning keeps repeated cycles from inflating
`learning_records`, and the decision ledger is append-only with
program/kind/subject indexes.

## Database changes

Additive only. New table `reasoning_decisions` (id, program_id, kind,
subject_kind, subject_ref, decision, confidence, rationale,
evidence_refs JSON, alternatives JSON, created_at) created by
`create_all`; `Database.record_reasoning_decision` /
`list_reasoning_decisions`. `SCHEMA_VERSION` 37 → 38; the 30 schema
assertions in `tests/` updated accordingly. No existing table altered.

## New services

- `AdaptiveReasoningEngine` (`for_program`, `build_context`,
  `stage_finding`, `transition_hypotheses`, `close_recommendations`,
  `prioritize`, `chain_for_url`, `run_cycle`, `normalized_adjustments`,
  `category_outcomes`, `record_outcome`) in
  `scanner/platform/vuln/adaptive_reasoning.py`.
- `canonical_adjustment_key`, `stage_for_verdict`, `STAGES` helpers.

## Files modified

- `scanner/platform/vuln/adaptive_reasoning.py` (new)
- `scanner/platform/vuln/__init__.py` (export)
- `scanner/core/db.py` (ReasoningDecision model, ledger methods,
  SCHEMA_VERSION 39)
- `scanner/workflow/workflows.py` (`adaptive_reasoning` runner +
  ModuleSpec)
- `scanner/cli/research_cli.py` (`research adaptive`,
  `adaptive-chain`, `adaptive-decisions`)
- `tests/test_adaptive_reasoning.py` (new, 10 tests)
- `tests/test_*.py` (30 files: schema assertion 37 → 38)
- `docs/adaptive_reasoning_engine.md` (this file)

## Migrations

None required (additive table via `create_all`, consistent with prior
research-layer schemas). Existing databases gain `reasoning_decisions`
on next `Database` open and are stamped schema 38.

## Future recommendations

- Feed cycle triggers from scan completion / monitoring bridge events
  instead of manual/CLI invocation for a truly continuous loop.
- Backfill `category:` learning subjects from legacy `planner:` rows
  once canonicalisation has soaked (keep the mapping indefinitely for
  old databases).
- Add batched bulk validation to `stage_finding` if finding counts
  grow past the per-cycle bound.
- Surface ranked actions + decision ledger in the GUI research views.
- Expire hypotheses with no evidence after N cycles (currently they
  stay `open` by design — absence of evidence is never negative here).
