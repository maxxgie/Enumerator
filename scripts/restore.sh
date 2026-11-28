#!/usr/bin/env bash
# Restore the scanner SQLite database from a backup file.
set -euo pipefail
if [ $# -lt 1 ]; then
  echo "Usage: restore.sh <backup-file> [db-path]" >&2
  exit 2
fi
SRC="$1"
DB_PATH="${2:-${SCANNER_DB:-/data/scanner.db}}"
python -c "from scanner.db import Database; Database('$DB_PATH').restore('$SRC')"
echo "Restored $SRC -> $DB_PATH"