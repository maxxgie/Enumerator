# 14 — Evidence Management System

**Status:** additive. **Depends on:** 12, 13.
**Preserves:** current report evidence.

## 1. Purpose
Centralized, tamper-evident evidence storage for requests, responses, screenshots, videos, logs, payloads, proof files, timestamps.

## 2. Scope
In: storage, tagging, comparison, export.
Out: public hosting.

## 3. Data model
- `evidence`: id, program_id, kind, path, sha256, size, mime, created_at, tags JSON, metadata JSON.
- `evidence_links`: finding_id, evidence_id.
- `evidence_chain`: evidence_id, prev_hash, hash (hash chain).

## 4. Interfaces
CLI: `evidence add/list/show/verify/export`.
API: `/api/evidence`.
Config: `evidence.max_bytes`, `evidence.encrypt` default true when key present.

## 5. Workflow
Modules submit artifacts → normalize/hash → encrypt at rest → link to finding → chain → export package.

## 6. Integrity
SHA-256 + hash chain; `evidence verify` detects tampering; timestamps UTC.

## 7. Export
Bundle JSON + files + manifest; redaction applied; encrypted optional.

## 8. Security
Encryption at rest; RBAC; signed URLs not used; audit access.

## 9. Tests
Unit: hashing, chain, redaction, export. Integration: finding evidence roundtrip.

## 10. Acceptance
Evidence is hash-verifiable, linked, tagged, and exportable without raw secrets.

## 11. Integration
All modules; reports 15.

## 12. Non-goals
No S3 dependency (local only; optional S3 later).
