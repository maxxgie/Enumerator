# 09 — Authentication Security Module

**Status:** additive. **Depends on:** 04, 11.
**Preserves:** existing auth platform for the scanner UI (separate concern).

## 1. Purpose
Analyze target authentication systems: login, registration, reset, sessions, cookies, JWT, OAuth, MFA; detect weaknesses with evidence.

## 2. Scope
In: login/registration/reset analysis, session/cookie analysis, JWT analysis, OAuth flow analysis, MFA workflow analysis.
Detect: weak sessions, token issues, account enumeration, auth weaknesses.
Out: credential attacks; account takeover.

## 3. Data model
- `auth_flows`: id, program_id, kind, url, steps JSON, observed_at.
- `auth_observations`: flow_id, rule, severity, evidence JSON.
- `jwt_analysis`: token_hash, alg, claims JSON, signature_verified bool, issues JSON.

## 4. Interfaces
CLI: `auth analyze --program --flow`, `auth jwt --token-file`.
API: `/api/auth/flows`.
Config: `auth.max_flows`, `auth.jwt.verify_signature` default true.

## 5. Workflow
Crawler/browser captures flow → classify → test safe checks → record observations → candidate findings.

## 6. Checks
- Session cookie flags/rotation/expiry; logout invalidation (safe).
- JWT alg (none/HS/RS confusion), weak secret indicators, claim anomalies; no cracking.
- OAuth redirect_uri/state/PKCE presence; scope overreach.
- MFA bypass indicators (response/flow diff), enrollment weaknesses.
- Account enumeration via differential responses (rate-limited).
All checks non-destructive.

## 7. Evidence
Sanitized flow steps, token metadata (never raw token), response diffs.

## 8. Security
Token values hashed; cookies redacted; no credential reuse; scope guard.

## 9. Tests
Unit: JWT parser, cookie parser, enumeration diff. Integration: mock auth flows.

## 10. Acceptance
Each observation maps to a rule and reproduction flow; no raw credentials stored.

## 11. Integration
Findings 13; browser 11; access 08.

## 12. Non-goals
No password spraying; no MFA bypass exploitation.
