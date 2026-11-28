# 04 — Professional Web Crawler

**Status:** additive. **Depends on:** 02, 03, existing `platform/workers.py`.
**Preserves:** scan pipeline and report formats.

## 1. Purpose
Production async crawler that maps URLs, parameters, forms, endpoints, and client-side routes for analysis modules.

## 2. Scope
In: async concurrent crawl, queue/prioritization, auth-aware sessions, cookies, JS rendering, recursive crawl, sitemap/robots, archive import, directory/file/API discovery.
Out: crawling out of scope; credential brute force.

## 3. Data model
- `crawl_jobs`: id, program_id, seed, status, config JSON, started/finished.
- `crawl_urls`: id, job_id, url, method, status, content_type, depth, priority, discovered_from, response_id.
- `crawl_params`: url_id, name, location (query/body/header/cookie), value_sample.
- `crawl_forms`: url_id, action, method, fields JSON.
- `crawl_sessions`: id, program_id, cookies encrypted, storage_state encrypted.

## 4. Interfaces
CLI: `crawl run --program --seed URL --auth-profile`, `crawl import sitemap|archive`.
API: `/api/crawl/jobs`, `/api/crawl/urls`.
Config: `crawl.max_depth`, `crawl.concurrency`, `crawl.respect_robots` (default true), `crawl.render_js` (default false).

## 5. Workflow
Seed → robots/sitemap → queue by priority → fetch/render → parse links/forms/params → enqueue → store response evidence → mark endpoints for modules 05/06/07.

## 6. Prioritization
High: in-scope, parameters, auth, API paths, admin. Low: static assets. Depth and host caps enforced. Duplicate URL canonicalization (query order, fragments, trailing slash).

## 7. Evidence
Full request/response with timestamps; DOM snapshot for rendered pages; crawl graph export.

## 8. Security
Scope guard on every request; auth storage encrypted; cookies never logged; robots respected unless explicitly overridden with audit.

## 9. Tests
Unit: canonicalization, priority, robots parser, sitemap parser, form extraction. Integration: mock site crawl with auth and JS.

## 10. Acceptance
Crawl produces deduplicated URL/param/form inventory with evidence and no out-of-scope requests.

## 11. Integration
`platform/workers.py` jobs; `verify/tls.py` for HTTPS; modules 05-07 consume `crawl_urls`.

## 12. Non-goals
No default JS rendering (opt-in); no external crawling services.
