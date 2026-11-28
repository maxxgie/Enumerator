# 21 — Security & Quality Requirements

**Status:** cross-cutting. **Applies to:** all modules.
**Preserves:** existing hardening.

## 1. Purpose
Define binding security, quality, and operational requirements for the platform.

## 2. Requirements
- Self-hosted; no mandatory external service.
- Secure storage: encryption at rest for secrets/evidence/notes when key configured.
- Authentication: local users, bcrypt/argon2, JWT/session; optional OIDC/SAML.
- RBAC: viewer/researcher/lead/admin per program.
- Audit logging: append-only hash chain for security-relevant events.
- Input validation: Pydantic at API/CLI boundaries.
- Error handling: no stack traces to clients; structured logs.
- Rate limiting/egress guard on all active testing.
- Testing coverage: unit + integration for every module; CI green.
- Dependency hygiene: pinned lockfile, SBOM, vulnerability scan.
- Backup/restore: DB + evidence encrypted; restore drill.
- Data retention: `retention_days` purge; legal hold override.

## 3. Controls matrix
| Area | Control | Verification |
|------|---------|--------------|
| Auth | RBAC + session | tests |
| Crypto | Fernet/argon2 | tests |
| Audit | hash chain | verify command |
| Scope | fail-closed | tests |
| Rate | limiter/breaker | tests |
| Input | Pydantic | tests |
| Errors | sanitized | tests |

## 4. Acceptance
No module ships without tests, docs, RBAC, audit, and scope enforcement. CI runs full suite and SAST.

## 5. Non-goals
No SOC2 certification claim; no external SIEM.
