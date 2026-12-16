#!/usr/bin/env sh
set -eu

# Usage: deploy/backup.sh [output.sql]
# Requires docker compose and a populated deploy/.env.
# Writes a pg_dump of the production database plus a .sha256 sidecar.
cd "$(dirname "$0")/.."
OUT="${1:-scanner-$(date -u +%Y%m%dT%H%M%SZ).sql}"
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml \
  exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > "$OUT"
test -s "$OUT" || { echo "backup empty, refusing to keep: $OUT" >&2; rm -f "$OUT"; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT" > "$OUT.sha256"
fi
printf 'backup written to %s\n' "$OUT"
