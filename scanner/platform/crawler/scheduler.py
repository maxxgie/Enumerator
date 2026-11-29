from __future__ import annotations

import asyncio
import heapq
from dataclasses import dataclass, field


@dataclass
class ScheduledURL:
    url: str
    depth: int
    source: str
    priority: int
    sequence: int


class PriorityScheduler:
    def __init__(self, max_pending: int | None = None) -> None:
        self.max_pending = max_pending
        self._heap: list[tuple[int, int, str, int, str]] = []
        self._sequence = 0
        self._seen: set[str] = set()

    def enqueue(self, url: str, depth: int = 0, source: str = "seed",
                priority: int = 50) -> bool:
        if url in self._seen:
            return False
        if self.max_pending is not None and len(self._heap) >= self.max_pending:
            return False
        self._seen.add(url)
        heapq.heappush(self._heap, (priority, self._sequence, url, depth, source))
        self._sequence += 1
        return True

    async def dequeue(self) -> ScheduledURL:
        _, sequence, url, depth, source = await asyncio.to_thread(heapq.heappop, self._heap)
        return ScheduledURL(url=url, depth=depth, source=source,
                            priority=0, sequence=sequence)

    def pending(self) -> int:
        return len(self._heap)

    def seen(self) -> set[str]:
        return set(self._seen)


class RateLimiter:
    def __init__(self, rate: float = 10.0):
        self.rate = max(0.1, float(rate))
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            now = loop.time()
            self._next = max(now, self._next) + 1.0 / self.rate
            delay = self._next - now
        if delay > 0:
            await asyncio.sleep(delay)