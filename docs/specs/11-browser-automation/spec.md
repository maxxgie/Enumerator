# 11 — Browser Automation Framework

**Status:** additive. **Depends on:** Playwright (already installed).
**Preserves:** existing screenshotter.

## 1. Purpose
Browser-based testing primitive: sessions, login automation, cookie storage, request/response interception, DOM analysis, screenshots, workflow recording/replay.

## 2. Scope
In: browser sessions, login automation, storage, interception, DOM, screenshots, recording/replay.
Out: headless farming; anti-bot bypass.

## 3. Data model
- `browser_sessions`: id, program_id, profile_id, storage_state encrypted, created_at.
- `browser_runs`: id, session_id, workflow_id, status, started/finished.
- `browser_events`: run_id, kind (request/response/dom/screenshot), payload JSON, evidence_id.
- `workflows`: id, program_id, name, steps JSON.

## 4. Interfaces
CLI: `browser session new`, `browser run --workflow`, `browser record`.
API: `/api/browser/runs`.
Config: `browser.headless` default true; `browser.timeout_ms`.

## 5. Workflow
Create session → optional login workflow → navigate in-scope → intercept → capture DOM/screenshot → emit events for modules 05/08/09/10.

## 6. Recording
Record user actions as JSON steps (click/type/navigate/wait); replay deterministically; secrets entered via `type_secret` handles, never stored.

## 7. Evidence
Screenshot PNG, DOM snapshot, request/response with redaction, timestamps.

## 8. Security
Scope guard on navigation; storage encrypted; no external uploads; audit.

## 9. Tests
Unit: workflow parse/replay, redaction. Integration: local app login + DOM capture.

## 10. Acceptance
A recorded workflow replays and produces evidence without manual steps.

## 11. Integration
All analysis modules; evidence 14.

## 12. Non-goals
No CAPTCHA solving; no anti-bot evasion.
