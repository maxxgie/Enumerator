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
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml exec scanner python -m scanner.main health
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml exec postgres pg_isready -U scanner -d scanner
curl -k https://127.0.0.1:8443/api/health
```

## 5. Backup and restore

```powershell
sh deploy/backup.sh
sh deploy/restore.sh scanner-YYYYMMDDTHHMMSSZ.sql
```

The API uses PostgreSQL server backups through `pg_dump`/`psql`; the SQLite
file-copy path remains for local development only.

## 6. Schema and upgrades

Alembic revisions live in `migrations/versions`. The current baseline plus
`0002_schema_v19` creates the schema and stamps `schema_version` to `19`.
Before an upgrade, back up PostgreSQL and test `alembic upgrade head` on a copy.

## 7. Operational limits

- Single node: no HA, no rolling upgrades, no multi-region.
- SQLite is not used in this target.
- API rate limiting is per process; nginx adds a second limit.
- Audit logs are JSONL under `/data/audit.jsonl`; rotate them outside the
  container.
- Store TLS keys and `.env` outside the repository and restrict permissions.
- Run periodic restore drills and dependency updates; this is not a substitute
  for a security assessment.