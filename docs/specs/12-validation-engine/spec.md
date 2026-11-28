# 12 — Vulnerability Validation Engine

**Status:** additive. **Depends on:** 10, 11.
**Preserves:** takeover proof/claim validation.

## 1. Purpose
Convert candidates into confirmed findings through verification, reproduction, request replay, response comparison, evidence, confidence scoring, false-positive reduction, duplicate detection.

## 2. Scope
In: verification, reproduction tracking, replay, comparison, evidence, confidence, FP reduction, dedupe.
Out: exploitation.

## 3. Data model
- `validations`: id, candidate_id, status, attempts, confidence, started/finished.
- `validation_runs`: id, validation_id, request/response hashes, result JSON.
- `finding_links`: candidate_id, finding_id.

## 4. Interfaces
CLI: `validate candidate --id`, `validate run --program`.
API: `/api/validate`.
Config: `validation.max_attempts`, `validation.require_negative_control` default true.

## 5. Workflow
Candidate → reproduce with same request → compare to baseline/negative → collect evidence → score confidence → promote/demote → link finding.

## 6. Confidence
Signals: reproducibility, differential strength, context correctness, negative control, uniqueness. Score 0-100 with explanation. Below threshold stays candidate.

## 7. Evidence
Paired request/response, marker, screenshot, timeline.

## 8. Security
Replay only in scope; rate-limited; secrets redacted.

## 9. Tests
Unit: scoring, dedupe, negative control. Integration: candidate → confirmed.

## 10. Acceptance
Every confirmed finding has reproduction steps, evidence, confidence, and negative control.

## 11. Integration
Findings 13; evidence 14; reports 15.

## 12. Non-goals
No auto-exploit; no confidence without evidence.
