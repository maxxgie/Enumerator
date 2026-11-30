#!/usr/bin/env sh
set -eu

# Usage: deploy/restore.sh backup.sql
# Restores into the running PostgreSQL container. Confirm with the operator first.
cd "$(dirname "$0")/.."
SRC="${1:?backup file required}"
test -f "$SRC"
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml \
  exec -T postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$SRC"
printf 'restored from %s\n' "$SRC"