#!/usr/bin/env sh
set -eu

# Usage: deploy/backup.sh [output.sql]
# Requires docker compose and a populated deploy/.env.
cd "$(dirname "$0")/.."
OUT="${1:-scanner-$(date -u +%Y%m%dT%H%M%SZ).sql}"
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml \
  exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$OUT"
printf 'backup written to %s\n' "$OUT"