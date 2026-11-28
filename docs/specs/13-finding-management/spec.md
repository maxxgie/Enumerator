# 13 — Finding Management System

**Status:** additive. **Depends on:** 12.
**Preserves:** existing findings/alerts.

## 1. Purpose
Full vulnerability lifecycle and workflow: New → Reviewing → Confirmed → Assigned → Testing → Fixed → Verified → Closed.

## 2. Scope
In: severity, CWE, CVSS, evidence, comments, timeline, assignment, duplicates, status history.
Out: external tracker sync (future).

## 3. Data model
- `findings`: id, program_id, asset_id, title, class, severity, cvss JSON, cwe, status, assignee, duplicate_of, created/updated.
- `finding_comments`: id, finding_id, author, body, created_at.
- `finding_history`: id, finding_id, from_status, to_status, actor, reason, created_at.
- `finding_evidence`: finding_id, evidence_id.

## 4. Interfaces
CLI: `finding list/show/assign/status/comment/dedupe`.
API: `/api/findings` CRUD + transitions.
Dashboard: findings board.

## 5. Workflow
Validated candidate → finding New → review → confirmed → assign → test → fixed → verified → closed. Transitions audited; illegal transitions rejected.

## 6. Scoring
CVSS 3.1/4.0 calculator; CWE mapping; severity derived; explainable.

## 7. Evidence
Linked evidence, comments, history, reproduction.

## 8. Security
RBAC; encrypted evidence refs; audit; no raw secrets.

## 9. Tests
Unit: transitions, CVSS, dedupe, CWE. Integration: candidate → finding lifecycle.

## 10. Acceptance
Every finding has severity, CWE/CVSS, evidence, reproduction, status history.

## 11. Integration
Reports 15; dashboard 19; analytics 20.

## 12. Non-goals
No automatic disclosure; no external sync.
