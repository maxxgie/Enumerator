# 07 — API Security Testing Platform

**Status:** additive. **Depends on:** 04, 06.
**Preserves:** existing HTTP verifier.

## 1. Purpose
Discover and analyze REST/GraphQL/OpenAPI surfaces and provide testing assistance for IDOR/BOLA, rate limits, sensitive data, mass assignment.

## 2. Scope
In: REST endpoint/param/auth/response analysis; GraphQL detection/schema/query analysis; OpenAPI/Swagger import/mapping/param extraction; testing assistance.
Out: automated exploitation; destructive requests.

## 3. Data model
- `api_specs`: id, program_id, format (openapi/graphql/postman), source, content_hash, imported_at.
- `api_endpoints`: id, spec_id, method, path, params JSON, auth_type, responses JSON.
- `api_graphql`: endpoint_id, schema_hash, types JSON, queries JSON.
- `api_tests`: id, endpoint_id, kind, status, evidence JSON.

## 4. Interfaces
CLI: `api import --spec FILE`, `api discover --program`, `api test --kind idor|bola|ratelimit|massassign`.
API: `/api/api/specs`, `/api/api/endpoints`, `/api/api/tests`.
Config: `api.max_requests`, `api.allow_destructive` default false.

## 5. Workflow
Import spec or discover from crawl/JS → normalize endpoints → identify auth/params → run assistance checks → emit candidate findings with evidence.

## 6. Checks
- IDOR/BOLA: object ID parameter detection, two-user comparison (requires two authorized sessions), response diff.
- Rate limit: bounded request burst, 429/limit headers, no lockout.
- Sensitive data: response field classification (PII/secret patterns).
- Mass assignment: parameter pollution candidates from spec vs observed.
- GraphQL: introspection (if enabled), query depth/complexity, field suggestions.
All checks are evidence-producing and rate-limited.

## 7. Evidence
Request/response pairs, spec excerpt, diff, timestamps; secrets redacted.

## 8. Security
Two-user tests require explicit authorized identities; destructive methods blocked; scope guard; audit.

## 9. Tests
Unit: OpenAPI parser, GraphQL parser, IDOR diff, rate-limit parser. Integration: mock API with two users.

## 10. Acceptance
Imported spec maps to endpoints; each test yields reproducible evidence or a documented negative.

## 11. Integration
Findings 13; access control 08; auth 09.

## 12. Non-goals
No fuzzing payloads by default; no third-party API calls.
