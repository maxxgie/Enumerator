"""Local resource monitoring and adaptive concurrency control.

Uses only the standard library (no external services / dependencies):
- CPU: process CPU time deltas over a sampling window.
- Memory: tracemalloc peak/current for this process.
- Adaptive concurrency: adjusts a concurrency limit up/down based on the
  observed failure rate so large scans stay stable without overload.
"""

from __future__ import annotations

import os
import time
import tracemalloc


class ResourceMonitor:
    """Sample process CPU and memory usage."""

    def __init__(self):
        self._last_proc = time.process_time()
        self._last_wall = time.time()
        self.cpu_percent = 0.0
        self.cores = os.cpu_count() or 1

    def sample(self) -> dict:
        now_wall = time.time()
        now_proc = time.process_time()
        wall = now_wall - self._last_wall
        # Only recompute over a meaningful window: dividing a CPU delta by
        # a near-zero wall delta (back-to-back samples can be microseconds
        # apart on Linux) yields absurd percentages on an idle process.
        # Shorter gaps keep the previous estimate and extend the window.
        if wall >= 0.01:
            cpu = max((now_proc - self._last_proc) / wall, 0.0)
            self._last_wall = now_wall
            self._last_proc = now_proc
            self.cpu_percent = round(cpu * 100.0, 2)

        if not tracemalloc.is_tracing():
            tracemalloc.start()
        current, peak = tracemalloc.get_traced_memory()
        return {
            "cpu_percent": self.cpu_percent,
            "cpu_cores": self.cores,
            "memory_current_mb": round(current / (1024 * 1024), 2),
            "memory_peak_mb": round(peak / (1024 * 1024), 2),
            "timestamp": now_wall,
        }

    def within_limits(self, max_cpu_percent: float = 100.0,
                      max_memory_mb: float | None = None) -> bool:
        s = self.sample()
        if s["cpu_percent"] > max_cpu_percent:
            return False
        return not (max_memory_mb is not None and s["memory_current_mb"] > max_memory_mb)


class AdaptiveConcurrency:
    """Dynamic concurrency controller.

    Starts at ``initial`` and adjusts within [min, max] based on the failure
    rate of the last window: high failure -> reduce, low failure -> increase.
    """

    def __init__(self, initial: int = 50, minimum: int = 5, maximum: int = 500,
                 failure_threshold: float = 0.2, step: int = 5):
        self.minimum = minimum
        self.maximum = maximum
        self.current = max(minimum, min(initial, maximum))
        self.failure_threshold = failure_threshold
        self.step = step
        self._window: list[bool] = []

    def record(self, success: bool) -> None:
        self._window.append(success)
        if len(self._window) >= 20:
            self._reassess()

    def _reassess(self) -> None:
        failures = sum(1 for ok in self._window if not ok)
        rate = failures / len(self._window)
        if rate > self.failure_threshold:
            self.current = max(self.minimum, self.current - self.step)
        elif rate == 0:
            self.current = min(self.maximum, self.current + self.step)
        self._window.clear()

    def value(self) -> int:
        return self.current