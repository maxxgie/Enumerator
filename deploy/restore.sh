#!/usr/bin/env sh
set -eu

# Usage: CONFIRM_RESTORE=yes deploy/restore.sh backup.sql
# Restores a pg_dump produced by backup.sh into the running PostgreSQL
# container. The dump was taken without --clean, so restoring into a
# populated database fails loudly (ON_ERROR_STOP) instead of merging:
# stop the scanner/worker services or use a fresh volume for a full
# restore. Requires docker compose and deploy/.env.
cd "$(dirname "$0")/.."
SRC="${1:?backup file required}"
test -f "$SRC"
if [ "${CONFIRM_RESTORE:-}" != "yes" ]; then
  echo "refusing to restore without CONFIRM_RESTORE=yes" >&2
  exit 1
fi
if [ -f "$SRC.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
  sha256sum -c "$SRC.sha256"
fi
docker compose --env-file deploy/.env -f deploy/docker-compose.prod.yml \
  exec -T postgres \
  sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' < "$SRC"
printf 'restored from %s\n' "$SRC"
