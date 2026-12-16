# Production deployment runbook

Single-host Docker Compose stack: `postgres` → `scanner` (API, :8088 internal) + `worker` → `nginx` (TLS termination, host ports 80/443 published on localhost).

## First deploy

1. Copy `deploy/.env.example` to `deploy/.env` and set strong values for `POSTGRES_PASSWORD`, `SCANNER_JWT_SECRET`, `SCANNER_ENCRYPTION_KEY`, `SCANNER_REPORT_SECRET`. Never commit `.env`.
2. Place TLS certificates: `deploy/nginx/certs/fullchain.pem` and `deploy/nginx/certs/privkey.pem` (see `deploy/nginx/tls.conf`; set `server_name` to your hostname).
3. `docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml up -d --build`
4. Smoke checklist:
   - `docker compose ... ps` — all four services healthy/running.
   - `curl -k https://localhost/health` returns 200.
   - `curl -k https://localhost/openapi.json` returns the API schema.
   - Logs free of tracebacks: `docker compose ... logs --tail=100 scanner worker`.

## Backup / restore drill

```sh
deploy/backup.sh                 # writes scanner-<ts>.sql + .sha256 sidecar
CONFIRM_RESTORE=yes deploy/restore.sh scanner-<ts>.sql
```

Restore refuses to run without `CONFIRM_RESTORE=yes`, verifies the checksum when present, and fails loudly (`ON_ERROR_STOP`) rather than merging into a populated database — stop `scanner`/`worker` or use a fresh `postgres-data` volume for a full restore. Run this drill before first production use and after every major upgrade.

## Logs and observability

- All services use the `x-logging` anchor (json-file, 10m × 5 files). Inspect with `docker compose ... logs -f <service>`.
- Prometheus alert rules: `deploy/observability/alerts.yml`; Grafana dashboard: `deploy/observability/grafana-dashboard.json`. The `/metrics` endpoint is restricted to `10.0.0.0/8` in nginx.
- Application audit trail: `/data/audit.jsonl` on the `scanner-data` volume.

## Upgrade / rollback

1. `deploy/backup.sh` first.
2. `git pull`, rebuild: `docker compose ... up -d --build scanner worker`.
3. Migrations run on startup (`alembic upgrade head`); if startup fails, restore the backup and redeploy the previous image tag.

## Notes

- API rate limit defaults to 120/min (`SCANNER_API_RATE_LIMIT`); nginx adds a burst limit zone.
- Alternative topologies are provided for reference: `deploy/kubernetes.yaml`, `deploy/helm/`.
