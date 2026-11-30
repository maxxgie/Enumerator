# Upgrade Guide

## Schema migrations

- Schema version is tracked in the `meta` table (`Database.schema_version()`).
- Current version: `30` (`SCHEMA_VERSION` in `db.py`).
- v30 adds the `legal_holds` table for data-retention legal hold overrides
  (held programs are never purged).
- v29 adds `analytics_daily`, `analytics_tech`, and `analytics_severity` tables
  for reproducible reporting & analytics (daily aggregates, tech adoption,
  severity trends, CSV/JSON export).
- v28 adds `auto_workflows`, `auto_workflow_runs`, `auto_workflow_steps`, and
  `auto_schedules` tables for the automation workflow engine (DAG pipelines,
  retries, resume, schedules).
- v27 adds `kb_entries`, `kb_links`, and `kb_attachments` tables for the
  research knowledge base (encrypted notes/payloads/methods, tagging, search).
- v26 adds `technologies`, `tech_assets`, and `tech_rules` tables for the
  technology intelligence engine (passive signature detection, versioning,
  risk mapping, recommendations).
- v25 adds `report_templates` and `finding_reports` tables for Bugcrowd-style
  per-finding report generation (md/html/json, VRT category, redacted evidence).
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