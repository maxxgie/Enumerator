# Advanced Parameter Intelligence (Phase 1)

Phase 1 of the security-assessment-suite expansion. It is fully additive: it
reuses the existing crawler, endpoint, JS, evidence, finding, reporting,
dashboard, API, CLI, and workflow infrastructure and adds one new table
(`parameter_intel`, schema v31).

## What it does

Aggregates every parameter the platform has already discovered from four
sources and records a normalized, classified row per parameter:

1. Crawler parameters (`list_crawl_params`).
2. Endpoint query + POST body parameters (`list_endpoints`, `list_crawl_urls`).
3. Parameters extracted from JavaScript (`list_js_files`).
4. Crawl URL query strings.

Each row captures: `name`, `location` (query/body/js/path), `endpoint`,
`method`, inferred `datatype`, rule-based `risk`, `category`, `source`, a
`value_sample`, and first/last-seen timestamps. Uniqueness is enforced on
`(program_id, endpoint, name, location)`.

## Classification rules

| Category     | Risk   | Example names                                   |
|--------------|--------|-------------------------------------------------|
| auth         | high   | token, session, password, api_key, jwt          |
| authz        | high   | role, admin, is_admin, access, grant            |
| file_path    | high   | file, path, dir, filename, download             |
| redirect     | high   | url, redirect, next, return, callback           |
| upload       | high   | upload, file, attachment, media                 |
| sensitive    | high   | ssn, credit, card, secret, pin                  |
| user_id      | medium | id, user_id, uid, account                       |
| object_id    | medium | object_id, oid, ref, key                        |
| debug        | medium | debug, test, dev, verbose                       |
| search       | medium | q, query, search, filter, sort                  |
| other        | low    | anything else                                   |

`infer_datatype()` maps names to `int`, `uuid`, `email`, `url`, `path`,
`token`, `bool`, or `string`.

## Engine

`scanner/platform/param_intel.py` — `ParameterIntelligenceEngine.for_program(db, pid, cfg)`:

- `collect()` — read the four sources, classify, and persist via
  `record_parameter_intel`.
- `generate_findings()` — emit findings through `EvidenceStore` +
  `create_finding_from_candidate`, deduplicated by `(class, subdomain)`.
- `run()` — collect + generate_findings.
- `summary()` / `export()` — counts and JSON export.

## Surfaces

- **CLI**: `parameters collect|list|dangerous|stats|export`.
- **API**: `GET /api/parameters`, `GET /api/parameters/stats`,
  `POST /api/parameters/collect`.
- **Workflow**: `parameters` module (depends on recon).
- **Dashboard**: `parameters` page.
- **Reporting**: `Report.save_parameter_report(db, program_id, out_dir)`.
- **DB**: `record_parameter_intel`, `list_parameter_intel`,
  `parameter_intel_stats`.

## Schema

Introduced at `SCHEMA_VERSION = "31"`, migration `0014_schema_v31.py` (new table only;
`Base.metadata.create_all` + meta update, matching the existing pattern).

## Tests

`tests/test_param_intel.py` — 4 tests (classification/datatype, collect,
run/findings, API + dashboard). Full suite **381 passed**.