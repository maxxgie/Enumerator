#!/usr/bin/env bash
# Backup the scanner SQLite database with a timestamped filename.
set -euo pipefail
DB_PATH="${SCANNER_DB:-/data/scanner.db}"
BACKUP_DIR="${BACKUP_DIR:-/data/backups}"
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%d_%H%M%S)"
OUT="$BACKUP_DIR/scanner_${STAMP}.db"
python -c "from scanner.db import Database; Database('$DB_PATH').backup('$OUT')"
echo "Backup written: $OUT"
# Retention: keep the newest 14 backups
ls -1t "$BACKUP_DIR"/scanner_*.db 2>/dev/null | tail -n +15 | xargs -r rm -f