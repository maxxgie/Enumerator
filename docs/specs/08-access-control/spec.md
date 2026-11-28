# 08 — Access Control Testing Module

**Status:** additive. **Depends on:** 07, 11.
**Preserves:** authorization gate.

## 1. Purpose
Structured authorization testing workflows: capture, replay, modify, compare users/roles, map permissions, detect horizontal/vertical privilege issues and IDOR/BOLA.

## 2. Scope
In: request capture, replay, parameter modification, object ID testing, user/role comparison, permission mapping.
Out: brute force; real user data access beyond authorized test accounts.

## 3. Data model
- `auth_profiles`: id, program_id, role, user_ref, cookies/storage encrypted, scopes JSON.
- `access_tests`: id, program_id, endpoint_id, kind (horizontal/vertical/idor/bola), status, evidence.
- `permission_map`: endpoint_id, role, allowed, method.

## 4. Interfaces
CLI: `access profile add`, `access test --program --kind`, `access map`.
API: `/api/access/tests`.
Config: `access.require_two_profiles` default true for horizontal.

## 5. Workflow
Capture request from crawl/proxy → select profiles → replay with substitutions → compare status/body/length → classify → evidence.

## 6. Rules
- Horizontal: user A vs user B same role, object ownership.
- Vertical: low vs high role, admin endpoints.
- IDOR/BOLA: numeric/UUID/object references.
- Permission map built from observed allowed/denied matrix.
Every result requires differential evidence, not status alone.

## 7. Evidence
Two request/response pairs, substitution log, comparison summary.

## 8. Security
Profiles encrypted; no password storage (session cookies only); explicit test accounts; audit.

## 9. Tests
Unit: substitution, comparison, classification. Integration: mock app with roles.

## 10. Acceptance
A test produces a permission matrix and reproducible differential evidence.

## 11. Integration
API 07; browser 11; findings 13.

## 12. Non-goals
No automated account creation; no production data modification.
