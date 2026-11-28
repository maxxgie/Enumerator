# Upgrade Guide

## Schema migrations
- Schema version is tracked in the `meta` table (`Database.schema_version()`).
- Current version: `SCHEMA_VERSION` in `db.py`.
- `Base.metadata.create_all` adds new tables/columns on startup for SQLite.
  For PostgreSQL, run the Alembic workflow (see `alembic/`).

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