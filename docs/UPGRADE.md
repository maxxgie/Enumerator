# Upgrade Guide

## Schema migrations

- Schema version is tracked in the `meta` table (`Database.schema_version()`).
- Current version: `24` (`SCHEMA_VERSION` in `db.py`).
- v24 adds `evidence`, `evidence_links`, and `evidence_chain` tables for the
  centralized tamper-evident evidence store (SHA-256 + hash chain, optional
  Fernet encryption at rest, redacted export bundles).
- v23 adds finding management columns (`asset_id`, `title`, `vuln_class`,
  `cvss`, `cwe`, `duplicate_of`) and `finding_evidence`.
- v22 adds `validations`, `validation_runs`, and `finding_links`.
- v18 adds real `endpoints` and `parameters` tables for crawler intelligence.
  Existing `web_urls`, `js_files`, `tech_hits`, and crawl tables are reused.
- `Base.metadata.create_all` adds new tables/columns on startup for SQLite.
  For PostgreSQL, run the Alembic workflow (see `alembic/`).
- No destructive crawler data migration is performed. Set
  `settings.crawl_retention_days` to purge old crawler jobs/URLs/parameters.
## Zero-downtime upgrade (Kubernetes)
1. Build new image.
2. `kubectl set image deployment/scanner scanner=<new>` — rolling update.
3. Readiness probe `/api/health` gates traffic.
4. Workers drain via `WorkerRegistry` (old workers heartbeat out).

## Rollback
- Restore DB: `python -m scanner.main db restore --src backup.db`
- Rollback image: `kubectl rollout undo deployment/scanner`

## Compatibility
- API versioned via `/api/version`; additive changes only within v1.