# Single-node internal production runbook

This target is Docker Compose on one internal host with PostgreSQL, one API
container, one worker container, and nginx TLS termination. It is not HA and
must not be exposed directly to the internet.

## 1. Prepare the host

- Install Docker Engine and Compose v2.
- Create `deploy/.env` from `deploy/.env.example`.
- Replace every `change-me` value. Generate secrets with `openssl rand -hex 32`.
- Put TLS certificates in `deploy/nginx/certs/fullchain.pem` and
  `deploy/nginx/certs/privkey.pem`.
- Set `POSTGRES_PASSWORD`, `SCANNER_JWT_SECRET`, `SCANNER_ENCRYPTION_KEY`, and
  `SCANNER_REPORT_SECRET`. Never commit `.env`.

## 2. Configure scope

`deploy/config.prod.yaml` intentionally starts with an empty scope and no
authorized roots. Add the program roots only after written authorization:

```yaml
scope:
  allow: [example.com]
authorization:
  program: "client-program"
  roots: [example.com]
```

The scanner fails closed while these lists are empty.

## 3. Start

```powershell
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml up -d --build
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml ps
```

nginx binds to `127.0.0.1:8443` by default. Put an internal load balancer or
SSH tunnel in front of it; do not publish the API container directly.

## 4. Health and smoke checks

```powershell
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml exec scanner python -m scanner.main config preflight
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml exec scanner python -m scanner.main health
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml exec postgres pg_isready -U scanner -d scanner
curl -k https://127.0.0.1:8443/api/health
```

`config preflight` fails closed if any of `POSTGRES_PASSWORD`,
`SCANNER_JWT_SECRET`, `SCANNER_ENCRYPTION_KEY`, `SCANNER_REPORT_SECRET` is
unset or still the `change-me` default, or if the TLS cert/key is missing.

Browser-automation and screenshot verification need Playwright's Chromium
installed in the image (`python -m playwright install --with-deps chromium`);
without it those features are unavailable but the rest of the scanner runs.

## 5. Backup and restore

```powershell
sh deploy/backup.sh
sh deploy/restore.sh scanner-YYYYMMDDTHHMMSSZ.sql
```

The API uses PostgreSQL server backups through `pg_dump`/`psql`; the SQLite
file-copy path remains for local development only.

## 6. Schema and upgrades

Alembic revisions live in `migrations/versions`; the Alembic chain runs
`0001_baseline` through `0015_schema_v32` (v32 consolidates the legacy
`orgs` table into `organizations`). Schema versions after v32 are applied
by `Database` migrations in `db.py`; `SCHEMA_VERSION` is currently `38`.
Before an upgrade, back up PostgreSQL and test `alembic upgrade head` on a copy.

## 6a. Scheduled reports, API keys, and the dead-letter queue

- Scheduled reports: `python -m scanner.main schedule add/list/enable/rm` and
  `report run-due`. Drive `run-due` from cron/systemd; one-shot schedules
  disable themselves after running, `every <n> <unit>` schedules recur.
- API keys: `apikey migrate` bulk-hashes any legacy plaintext keys;
  `apikey reset <user>` rotates a key. Keys auto-upgrade to hashed form on use.
- Queue: failed tasks move to a persisted dead-letter state; inspect with
  `queue dead` and re-drive with `queue requeue <id>`. Cancel with
  `queue cancel <id>`.

## 7. Operational limits

- Single node: no HA, no rolling upgrades, no multi-region.
- SQLite is not used in this target.
- API rate limiting is per process; nginx adds a second limit.
- Audit logs are JSONL under `/data/audit.jsonl`; rotate them outside the
  container.
- Store TLS keys and `.env` outside the repository and restrict permissions.
- Run periodic restore drills and dependency updates; this is not a substitute
  for a security assessment.