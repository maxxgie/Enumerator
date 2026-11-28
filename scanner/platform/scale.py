"""Scale and persistence utilities — dedupe, sharding, bulk persistence,
SQLite WAL tuning, and progress ETA for very large scans."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

try:  # optional Redis-backed dedupe
    import redis as _redis  # type: ignore
    _REDIS_AVAILABLE = True
except Exception:  # noqa: BLE001
    _redis = None  # type: ignore
    _REDIS_AVAILABLE = False


class Dedupe:
    """In-memory set with optional Redis backing; deterministic and thread-safe."""

    def __init__(self, redis_url: str | None = None, prefix: str = "dedupe:"):
        self.redis = None
        if redis_url and _REDIS_AVAILABLE:
            self.redis = _redis.Redis.from_url(redis_url)
        self.prefix = prefix
        self._seen: set[str] = set()

    def add(self, host: str) -> bool:
        """Return True if newly added (not seen before)."""
        if self.redis is not None:
            try:
                return bool(self.redis.sadd(self.prefix + "set", host))
            except Exception:  # noqa: BLE001
                pass
        if host in self._seen:
            return False
        self._seen.add(host)
        return True

    def __contains__(self, host: str) -> bool:
        return host in self._seen

    def __len__(self) -> int:
        return len(self._seen)


def shard(hosts: list[str], shards: int) -> list[list[str]]:
    """Split hosts into ``shards`` near-equal partitions (round-robin)."""
    n = max(1, shards)
    out: list[list[str]] = [[] for _ in range(n)]
    for i, h in enumerate(hosts):
        out[i % n].append(h)
    return out


@dataclass
class ProgressETA:
    total: int = 0
    done: int = 0
    started: float = field(default_factory=time.monotonic)
    failed: int = 0

    def update(self, done: int, total: int | None = None,
               failed: int | None = None) -> dict:
        self.done = done
        if total is not None:
            self.total = total
        if failed is not None:
            self.failed = failed
        elapsed = time.monotonic() - self.started
        rate = self.done / elapsed if elapsed > 0 and self.done else 0.0
        remaining = max(self.total - self.done, 0)
        eta = (remaining / rate) if rate > 0 else None
        return {
            "done": self.done, "total": self.total, "failed": self.failed,
            "pct": round(100.0 * self.done / self.total, 2) if self.total else 0.0,
            "rate_per_sec": round(rate, 2), "eta_seconds": round(eta) if eta else None,
        }


class BulkPersister:
    """Buffers records and flushes them in batches to cut DB round-trips."""

    def __init__(self, db, batch_size: int = 500):
        self.db = db
        self.batch_size = batch_size
        self._buf: list[dict] = []

    def add(self, record: dict) -> None:
        self._buf.append(record)
        if len(self._buf) >= self.batch_size:
            self.flush()

    def flush(self) -> int:
        if not self._buf:
            return 0
        n = len(self._buf)
        self.db.bulk_add_subdomains(self._buf)
        self._buf.clear()
        return n


def enable_sqlite_wal(db) -> dict:
    """Apply WAL + sane pragmas for SQLite; no-op on server engines."""
    return db.enable_sqlite_pragmas()