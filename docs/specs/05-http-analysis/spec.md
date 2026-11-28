# 05 — HTTP Security Analysis Engine

**Status:** additive. **Depends on:** 04.
**Preserves:** existing verifier HTTP checks.

## 1. Purpose
Analyze crawled/fetched HTTP traffic for header, response, and behavior weaknesses with reproducible evidence.

## 2. Scope
In: security headers, CSP, HSTS, CORS, cookies, cache headers; error leakage, debug info, stack traces, version disclosure, info exposure; redirect chains, response/content comparison, auth behavior.
Out: active exploitation.

## 3. Data model
- `http_observations`: id, url_id, kind, key, value, severity, evidence JSON.
- `http_baselines`: id, url_id, status, headers_hash, body_hash, content_length.
- `http_diffs`: baseline_id, current_id, changed_fields JSON.

## 4. Interfaces
CLI: `http analyze --program --job`, `http diff --baseline`.
API: `/api/http/observations`.
Dashboard: header/CSP panels.

## 5. Workflow
Consume crawl responses → parse headers/cookies/body → apply rules → create observations → baseline/diff for repeat runs.

## 6. Rules
- Missing/weak CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy.
- CORS wildcard/credential reflection; cookie flags (Secure/HttpOnly/SameSite).
- Cache-Control on sensitive paths.
- Error leakage: stack traces, framework errors, debug params, version banners.
- Redirect chain to external/different host; auth redirect behavior.
Each observation includes request/response excerpt and rule ID.

## 7. Evidence
Sanitized request/response (secrets redacted), headers, body hash, screenshot optional.

## 8. Security
Redact Authorization/Cookie/Set-Cookie values; store hashes by default; full capture opt-in encrypted.

## 9. Tests
Unit: each rule positive/negative, redaction, diff. Integration: mock server with known headers.

## 10. Acceptance
Every observation has rule ID, severity, evidence pointer, and reproduction request.

## 11. Integration
`verify/verifier.py` shares HTTP client; findings module 13.

## 12. Non-goals
No automatic header fixing; no external scoring APIs.
