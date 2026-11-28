"""JSONL audit log — timestamped record of every action taken — plus structured,
rotating application logging."""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: str | Path, max_bytes: int = 10 * 1024 * 1024,
                 backup_count: int = 5):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.max_bytes = max_bytes
        self.backup_count = backup_count

    def write(self, event: str, **fields: Any) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **fields,
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self._maybe_rotate()
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def _maybe_rotate(self) -> None:
        try:
            if self.path.exists() and self.path.stat().st_size >= self.max_bytes:
                for i in range(self.backup_count - 1, 0, -1):
                    src = self.path.with_suffix(self.path.suffix + f".{i}")
                    dst = self.path.with_suffix(self.path.suffix + f".{i + 1}")
                    if src.exists():
                        src.replace(dst)
                self.path.replace(self.path.with_suffix(self.path.suffix + ".1"))
        except Exception:  # noqa: BLE001
            pass

    def tail(self, limit: int = 100) -> list[dict]:
        """Return the most recent ``limit`` audit records (oldest-first)."""
        if not self.path.exists():
            return []
        with self._lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        records: list[dict] = []
        for line in lines[-limit:]:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records

    def count(self) -> int:
        if not self.path.exists():
            return 0
        return len(self.path.read_text(encoding="utf-8").splitlines())


class StructuredLogger:
    """JSON structured logger with size-based rotation, for application logs.

    Emits one JSON object per line so logs are machine-parseable by ingestion
    pipelines while remaining human-readable.
    """

    def __init__(self, name: str = "scanner", logfile: str | Path | None = None,
                 level: int = logging.INFO, max_bytes: int = 10 * 1024 * 1024,
                 backup_count: int = 5):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)
        self.logger.propagate = False
        if not self.logger.handlers:
            fmt = logging.Formatter("%(message)s")
            if logfile:
                Path(logfile).parent.mkdir(parents=True, exist_ok=True)
                handler = RotatingFileHandler(
                    logfile, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8")
            else:
                handler = logging.StreamHandler()
            handler.setFormatter(fmt)
            self.logger.addHandler(handler)

    def _emit(self, level: int, event: str, **fields: Any) -> None:
        self.logger.log(level, json.dumps(
            {"ts": datetime.now(timezone.utc).isoformat(), "level": logging.getLevelName(level),
             "event": event, **fields}, ensure_ascii=False))

    def debug(self, event: str, **f: Any) -> None:
        self._emit(logging.DEBUG, event, **f)

    def info(self, event: str, **f: Any) -> None:
        self._emit(logging.INFO, event, **f)

    def warning(self, event: str, **f: Any) -> None:
        self._emit(logging.WARNING, event, **f)

    def error(self, event: str, **f: Any) -> None:
        self._emit(logging.ERROR, event, **f)

    def close(self) -> None:
        """Flush and close all handlers (release file handles)."""
        for h in list(self.logger.handlers):
            try:
                h.flush()
                h.close()
            except Exception:  # noqa: BLE001
                pass
            self.logger.removeHandler(h)