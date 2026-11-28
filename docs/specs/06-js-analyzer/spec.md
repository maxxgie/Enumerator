# 06 — JavaScript Security Analyzer

**Status:** additive. **Depends on:** 04.
**Preserves:** existing JS-based fingerprinting.

## 1. Purpose
Collect and analyze client-side JavaScript for endpoints, secrets, internal URLs, source maps, and library versions.

## 2. Scope
In: JS collection, parsing, endpoint/API extraction, secret/token detection, internal URL discovery, source map analysis, library/version ID.
Detect: API keys, cloud credentials, JWTs, Firebase keys, internal services, debug endpoints.
Out: deobfuscation beyond source maps; exploitation.

## 3. Data model
- `js_files`: id, url_id, url, sha256, size, source_map_url, parsed_at.
- `js_endpoints`: js_file_id, method, url, params JSON, confidence.
- `js_secrets`: js_file_id, kind, value_hash, redacted_preview, entropy, confidence.
- `js_libraries`: js_file_id, name, version, source.

## 4. Interfaces
CLI: `js collect --program --job`, `js analyze`, `js secrets`.
API: `/api/js/files`, `/api/js/secrets`.
Config: `js.max_file_bytes`, `js.follow_source_maps` (default true).

## 5. Workflow
Crawler supplies JS URLs → download with scope guard → parse (AST/regex hybrid) → extract endpoints/secrets/libs → source map fetch → store evidence.

## 6. Detection
- Endpoint regex/AST: fetch/axios/XHR, GraphQL, relative URLs.
- Secrets: provider patterns (AWS, GCP, Firebase, Stripe, JWT, generic high-entropy) with entropy + context; value hashed, preview redacted.
- Source maps: resolve `sourcesContent`, map to original paths, detect internal hosts.
- Libraries: header/source fingerprints with version.

## 7. Evidence
JS file hash, matched snippet (redacted), source map metadata, endpoint list.

## 8. Security
Never store raw secret values; hash + redacted preview; encrypted blob optional. Scope guard before fetch.

## 9. Tests
Unit: secret patterns, endpoint extraction, source map parse, redaction. Integration: fixture JS with known key/endpoint.

## 10. Acceptance
Findings include file, line/position, rule, confidence, and redacted evidence; no raw secrets at rest.

## 11. Integration
Findings 13; API 07; tech 16.

## 12. Non-goals
No secret validation against live services; no exploit generation.
