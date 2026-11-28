# 01 — Program & Scope Management

**Status:** additive extension. **Depends on:** existing `core/scope.py`, `core/db.py`, `platform/auth.py`.
**Preserves:** current single-target scans, `scope.allow` enforcement, authorization gate.

## 1. Purpose
Provide a first-class program workspace so a researcher manages many bug bounty programs, their scopes, notes, and activity from one place. The existing scanner remains usable without a program, but every new module can attach to a program.

## 2. Scope
In: program CRUD, platform metadata, scope rules (allow/deny, domains, IPs, API scopes), testing restrictions, notes, status, timeline.
Out: automatic scope discovery from external platforms; legal advice.

## 3. Data model
- `programs`: id, name, platform (bugcrowd/hackerone/private/intigriti), url, status, notes, created_at, updated_at.
- `scope_rules`: id, program_id, kind (allow/deny), target_type (domain/ip/wildcard/api), value, source, created_at.
- `research_notes`: id, program_id, asset_id nullable, body, tags, created_at.
- `program_history`: id, program_id, event, actor, payload JSON, created_at.
- `program_members`: program_id, user_id, role (viewer/researcher/lead).

## 4. Interfaces
CLI: `program init/list/show/scope add/scope list/note add/history`.
API: `/api/programs`, `/api/programs/{id}/scope`, `/api/programs/{id}/notes`, `/api/programs/{id}/history`.
Config: `engagement init` writes a program-scoped config; `scope.allow` and `authorization.roots` are derived from active program.

## 5. Workflow
1. Create program with platform + URL.
2. Add allow/deny rules; deny always wins.
3. Attach engagement config; `--authorize` checks program membership and root match.
4. Every scan/finding/evidence row carries `program_id`.
5. Timeline records scope changes, scans, findings, exports.

## 6. Validation
- Deny rules override allow rules, including wildcard and IP CIDR.
- Program status `active/paused/closed`; closed programs reject new scans.
- Scope changes are audited and versioned.
- API scope entries support method + path pattern.

## 7. Evidence & reporting
Program profile exports as JSON; timeline included in report appendix.

## 8. Security
RBAC enforced at API and CLI; program lead can invite; researchers see only assigned programs. Notes encrypted at rest when `crypto_store` key is set.

## 9. Tests
Unit: rule precedence, CIDR matching, wildcard, status gate, RBAC. Integration: create program → scan → finding carries program_id.

## 10. Acceptance
A researcher can create a program, define scope, run an authorized scan, and see the program timeline without editing YAML.

## 11. Integration
`core/scope.py` gains `ProgramScope`; `main.py` `program` command group; `platform/api.py` routers.

## 12. Non-goals
No automatic login to Bugcrowd/HackerOne; no scope scraping.
