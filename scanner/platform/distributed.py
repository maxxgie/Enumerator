"""Distributed scan coordination.

Deterministic sharding plus an optional Redis-backed worker registry with
heartbeats and rebalancing. Works fully in-memory for single-node use and tests.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

try:  # optional
    import redis as _redis  # type: ignore
except Exception:  # noqa: BLE001
    _redis = None  # type: ignore


def shard_hosts(hosts: list[str], shard_count: int) -> list[list[str]]:
    n = max(1, shard_count)
    out: list[list[str]] = [[] for _ in range(n)]
    for i, h in enumerate(sorted(hosts)):
        out[i % n].append(h)
    return out


@dataclass
class Worker:
    worker_id: str
    shard: int
    last_heartbeat: float = field(default_factory=time.monotonic)
    hosts: int = 0


class Coordinator:
    """Assigns shards to workers and tracks liveness."""

    def __init__(self, shard_count: int = 1, redis_url: str | None = None,
                 ttl: float = 30.0):
        self.shard_count = max(1, shard_count)
        self.ttl = ttl
        self.redis = None
        if redis_url and _redis is not None:
            try:
                self.redis = _redis.Redis.from_url(redis_url)
            except Exception:  # noqa: BLE001
                self.redis = None
        self._workers: dict[str, Worker] = {}

    def plan(self, hosts: list[str]) -> list[list[str]]:
        return shard_hosts(hosts, self.shard_count)

    def register(self, worker_id: str, shard: int, hosts: int = 0) -> Worker:
        w = Worker(worker_id=worker_id, shard=shard % self.shard_count,
                   hosts=hosts)
        if self.redis is not None:
            try:
                self.redis.hset("scanner:workers", worker_id,
                                f"{w.shard}:{w.last_heartbeat}:{hosts}")
            except Exception:  # noqa: BLE001
                pass
        self._workers[worker_id] = w
        return w

    def heartbeat(self, worker_id: str) -> bool:
        w = self._workers.get(worker_id)
        if w is None:
            return False
        w.last_heartbeat = time.monotonic()
        if self.redis is not None:
            try:
                self.redis.hset("scanner:workers", worker_id,
                                f"{w.shard}:{w.last_heartbeat}:{w.hosts}")
            except Exception:  # noqa: BLE001
                pass
        return True

    def live_workers(self) -> list[Worker]:
        now = time.monotonic()
        return [w for w in self._workers.values() if now - w.last_heartbeat <= self.ttl]

    def rebalance(self, hosts: list[str]) -> dict[str, list[str]]:
        """Reassign all hosts across currently live workers (or shard ids)."""
        live = self.live_workers()
        if not live:
            return {str(i): part for i, part in enumerate(self.plan(hosts))}
        parts = shard_hosts(hosts, len(live))
        out: dict[str, list[str]] = {}
        for w, part in zip(live, parts):
            w.hosts = len(part)
            out[w.worker_id] = part
        return out