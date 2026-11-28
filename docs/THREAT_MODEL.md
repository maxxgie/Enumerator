# Threat Model

## Assets
- Confirmed takeover findings, evidence, credentials, API keys, report data.

## Trust boundaries
- Untrusted target responses (HTTP bodies/headers) → Verifier.
- Untrusted user input → CLI/API → DB.
- Report/dashboard output → browser (XSS surface).

## STRIDE summary
| Threat | Mitigation |
|--------|------------|
| Spoofing | bcrypt passwords, JWT, API keys, optional TOTP, lockout |
| Tampering | HMAC report signing, Fernet encryption, audit log |
| Repudiation | Immutable audit log + login history |
| Information disclosure | Secret vault (Fernet), `redact_secrets`, CSP/HSTS |
| Denial of service | Rate limiting, quotas, adaptive concurrency, scan locks |
| Elevation of privilege | RBAC + custom roles, tenant isolation |

## Attack surfaces
- **Verifier** parses attacker-controlled HTML — size-capped evidence, no eval.
- **Dashboard** HTML-escapes all target data (`html.escape`, Jinja autoescape).
- **API** enforces API-key/JWT + RBAC + rate limit + security headers.
- **Scope gate** prevents scanning out-of-scope roots (legal control).

## Residual risks
- Screenshot/Playwright fetches target pages (isolated, timeout-bounded).
- PDF/SARIF generation is offline; no template injection from targets.