# 17 — Research Knowledge Base

**Status:** additive. **Depends on:** 13.
**Preserves:** existing docs.

## 1. Purpose
Personal security knowledge system: payloads, patterns, notes, observations, previous findings, methods, lessons.

## 2. Scope
In: CRUD, tagging, search, linking to findings/assets, import/export.
Out: public sharing.

## 3. Data model
- `kb_entries`: id, program_id nullable, kind, title, body, tags JSON, created/updated.
- `kb_links`: entry_id, finding_id/asset_id.
- `kb_attachments`: entry_id, evidence_id.

## 4. Interfaces
CLI: `kb add/list/show/search/link/export`.
API: `/api/kb`.
Config: `kb.encrypt` default true.

## 5. Workflow
Create entry → tag → link → search full-text → export.

## 6. Search
SQLite FTS or in-memory index; filters by kind/tag/program.

## 7. Evidence
Attached evidence refs; export bundle.

## 8. Security
Encryption at rest; RBAC; audit.

## 9. Tests
Unit: CRUD, search, link, export. Integration: finding → KB link.

## 10. Acceptance
Researcher can capture and retrieve methods/payloads/notes with links.

## 11. Integration
Findings 13; dashboard 19.

## 12. Non-goals
No multi-tenant public wiki.
