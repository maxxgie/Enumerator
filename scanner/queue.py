"""Scan queue with pause/resume/cancel, priority, progress tracking, statistics,
retry with backoff, resource limits, and speed-mode presets."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

SPEED_PRESETS = {
    "fast": {"concurrency": 200, "per_request_delay": 0.0},
    "normal": {"concurrency": 50, "per_request_delay": 0.0},
    "deep": {"concurrency": 10, "per_request_delay": 0.5},
}


@dataclass
class QueueControl:
    paused: bool = False
    cancelled: bool = False


@dataclass
class ScanStats:
    """Live scan statistics with progress tracking."""

    total: int = 0
    completed: int = 0
    failed: int = 0
    in_progress: int = 0
    started_at: float | None = None
    updated_at: float | None = None
    elapsed: float = 0.0

    @property
    def processed(self) -> int:
        return self.completed + self.failed

    @property
    def progress_pct(self) -> float:
        if self.total <= 0:
            return 0.0
        return round(100.0 * self.processed / self.total, 2)

    @property
    def remaining(self) -> int:
        return max(self.total - self.processed, 0)

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "completed": self.completed,
            "failed": self.failed,
            "in_progress": self.in_progress,
            "processed": self.processed,
            "remaining": self.remaining,
            "progress_pct": self.progress_pct,
            "elapsed": round(self.elapsed, 3),
            "started_at": self.started_at,
            "updated_at": self.updated_at,
        }


@dataclass
class ScanQueue:
    hosts: list[str] = field(default_factory=list)
    control: QueueControl = field(default_factory=QueueControl)
    failed: list[str] = field(default_factory=list)
    priorities: dict[str, int] = field(default_factory=dict)
    max_hosts: int | None = None
    on_progress: object = None  # callable(ScanStats) -> None
    stats: ScanStats = field(default_factory=ScanStats)

    def add(self, host: str, priority: int = 0) -> None:
        """Add a host with an optional priority (higher runs first)."""
        if host not in self.hosts:
            self.hosts.append(host)
        self.priorities[host] = priority

    def prioritize(self, mapping: dict[str, int]) -> None:
        """Merge a {host: priority} mapping into the queue priorities."""
        self.priorities.update(mapping)

    def _ordered(self) -> list[str]:
        hosts = list(self.hosts)
        if self.max_hosts is not None:
            hosts = hosts[: self.max_hosts]
        # Stable sort by descending priority, preserving insertion order for ties.
        return sorted(hosts, key=lambda h: -self.priorities.get(h, 0))

    def pause(self) -> None:
        self.control.paused = True

    def resume(self) -> None:
        self.control.paused = False

    def cancel(self) -> None:
        self.control.cancelled = True

    def remaining(self) -> list[str]:
        return list(self.hosts)

    def _notify(self) -> None:
        if self.on_progress is None:
            return
        try:
            self.on_progress(self.stats)
        except Exception:  # noqa: BLE001
            pass

    async def run(self, worker, concurrency: int) -> list[dict]:
        """Process hosts with pause/cancel support, priority ordering, live stats.

        ``worker(host)`` may raise ``RetryableError`` to signal a retryable failure;
        the host is then placed on the retry list for ``retry_failed()``.
        """
        sem = asyncio.Semaphore(max(1, concurrency))
        results: list[dict] = []
        lock = asyncio.Lock()
        ordered = self._ordered()

        self.stats = ScanStats(total=len(ordered), started_at=time.monotonic())
        self._notify()

        async def guarded(host: str) -> None:
            if self.control.cancelled:
                return
            while self.control.paused and not self.control.cancelled:
                await asyncio.sleep(0.1)
            if self.control.cancelled:
                return
            async with sem:
                if self.control.cancelled:
                    return
                async with lock:
                    self.stats.in_progress += 1
                    self._notify()
                try:
                    res = await worker(host)
                except RetryableError:
                    async with lock:
                        self.failed.append(host)
                        self.stats.failed += 1
                        self.stats.in_progress -= 1
                        self.stats.updated_at = time.monotonic()
                        self.stats.elapsed = self.stats.updated_at - (self.stats.started_at or 0)
                        self._notify()
                    return
                except Exception:  # noqa: BLE001
                    async with lock:
                        self.failed.append(host)
                        self.stats.failed += 1
                        self.stats.in_progress -= 1
                        self.stats.updated_at = time.monotonic()
                        self.stats.elapsed = self.stats.updated_at - (self.stats.started_at or 0)
                        self._notify()
                    return
                async with lock:
                    results.append(res)
                    self.stats.completed += 1
                    self.stats.in_progress -= 1
                    self.stats.updated_at = time.monotonic()
                    self.stats.elapsed = self.stats.updated_at - (self.stats.started_at or 0)
                    self._notify()

        await asyncio.gather(*(guarded(h) for h in ordered))
        return results

    def retry_failed(self) -> list[str]:
        pending = list(self.failed)
        self.failed.clear()
        return pending


class RetryableError(Exception):
    """Raised by a worker to mark a host for the retry pass."""


def retry_delay(attempt: int, base: float = 0.5, cap: float = 120.0) -> float:
    """Exponential backoff with cap, used by the retry pass."""
    return min(base * (2 ** attempt), cap)


def apply_speed(cfg_settings: dict, speed: str) -> dict:
    """Return settings with concurrency/delay overridden by speed preset."""
    preset = SPEED_PRESETS.get(speed, SPEED_PRESETS["normal"])
    out = dict(cfg_settings)
    out["concurrency"] = preset["concurrency"]
    out["per_request_delay"] = preset["per_request_delay"]
    return out