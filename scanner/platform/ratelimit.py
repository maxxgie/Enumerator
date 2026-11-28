"""Adaptive rate limiting, backoff, circuit breaking, and rotation.

Designed for real targets that throttle or block: token-bucket limiter (global +
per-host), Retry-After aware backoff with jitter, a per-host circuit breaker,
and user-agent / proxy rotation.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148",
]


class TokenBucket:
    def __init__(self, rate: float, capacity: float | None = None):
        self.rate = max(0.1, rate)
        self.capacity = capacity or max(1.0, rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self.lock = threading.Lock()

    def consume(self, n: float = 1.0) -> float:
        """Block until ``n`` tokens are available; return waited seconds."""
        waited = 0.0
        while True:
            with self.lock:
                now = time.monotonic()
                self.tokens = min(self.capacity,
                                  self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= n:
                    self.tokens -= n
                    return waited
                need = (n - self.tokens) / self.rate
            time.sleep(min(need, 1.0))
            waited += min(need, 1.0)


class RateLimiter:
    """Global limiter plus optional per-host limiters."""

    def __init__(self, global_rate: float = 0.0, per_host_rate: float = 0.0):
        self.global_bucket = TokenBucket(global_rate) if global_rate > 0 else None
        self.per_host_rate = per_host_rate
        self._hosts: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        if self.global_bucket:
            self.global_bucket.consume()
        if self.per_host_rate > 0:
            with self._lock:
                b = self._hosts.get(host)
                if b is None:
                    b = TokenBucket(self.per_host_rate)
                    self._hosts[host] = b
            b.consume()


@dataclass
class Backoff:
    base: float = 0.5
    cap: float = 120.0
    jitter: float = 0.2

    def delay(self, attempt: int, status: int = 0,
              retry_after: str | None = None) -> float:
        if retry_after and retry_after.isdigit():
            return min(float(retry_after), self.cap)
        d = min(self.base * (2 ** max(0, attempt - 1)), self.cap)
        return d * (1.0 + random.uniform(-self.jitter, self.jitter))


class CircuitBreaker:
    """Per-host breaker: closed → open after N failures → half-open → closed."""

    def __init__(self, failure_threshold: int = 5, cooldown: float = 30.0):
        self.threshold = failure_threshold
        self.cooldown = cooldown
        self._fails: dict[str, int] = {}
        self._opened: dict[str, float] = {}
        self._lock = threading.Lock()

    def allow(self, host: str) -> bool:
        with self._lock:
            opened = self._opened.get(host)
            if opened is None:
                return True
            if time.monotonic() - opened >= self.cooldown:
                self._opened.pop(host, None)
                self._fails[host] = 0
                return True
            return False

    def record(self, host: str, success: bool) -> None:
        with self._lock:
            if success:
                self._fails[host] = 0
                self._opened.pop(host, None)
            else:
                self._fails[host] = self._fails.get(host, 0) + 1
                if self._fails[host] >= self.threshold:
                    self._opened[host] = time.monotonic()


class UserAgentRotator:
    def __init__(self, agents: list[str] | None = None):
        self.agents = agents or USER_AGENTS
        self._i = 0
        self._lock = threading.Lock()

    def next(self) -> str:
        with self._lock:
            ua = self.agents[self._i % len(self.agents)]
            self._i += 1
            return ua


class ProxyRotator:
    def __init__(self, proxies: list[str] | None = None):
        self.proxies = proxies or []
        self._i = 0
        self._lock = threading.Lock()

    def next(self) -> str | None:
        with self._lock:
            if not self.proxies:
                return None
            p = self.proxies[self._i % len(self.proxies)]
            self._i += 1
            return p