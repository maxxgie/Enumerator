"""Performance engineering (Phase 7).

Benchmark suite, profiling (CPU via cProfile, memory via tracemalloc), a
simple TTL cache strategy, and scaling/stress helpers. Stdlib only.
"""

from __future__ import annotations

import cProfile
import io
import pstats
import time
import tracemalloc
from collections import OrderedDict
from pathlib import Path


class TTLCache:
    """Bounded cache with per-entry TTL (cache strategy)."""

    def __init__(self, maxsize: int = 512, ttl_seconds: float = 60.0):
        self.maxsize = maxsize
        self.ttl = ttl_seconds
        self._data: OrderedDict = OrderedDict()

    def get(self, key):
        item = self._data.get(key)
        if not item:
            return None
        value, expiry = item
        if expiry and time.time() > expiry:
            del self._data[key]
            return None
        self._data.move_to_end(key)
        return value

    def set(self, key, value) -> None:
        self._data[key] = (value, time.time() + self.ttl if self.ttl else 0)
        self._data.move_to_end(key)
        while len(self._data) > self.maxsize:
            self._data.popitem(last=False)


def benchmark(func, iterations: int = 100) -> dict:
    """Time a callable over N iterations; returns timing stats."""
    start = time.perf_counter()
    for _ in range(iterations):
        func()
    elapsed = time.perf_counter() - start
    return {"iterations": iterations, "total_s": round(elapsed, 6),
            "per_call_ms": round(elapsed / iterations * 1000, 6),
            "ops_per_sec": round(iterations / elapsed, 2) if elapsed else 0}


def profile_cpu(func, top: int = 10) -> dict:
    """Run func under cProfile; return top cumulative functions."""
    pr = cProfile.Profile()
    pr.enable()
    func()
    pr.disable()
    buf = io.StringIO()
    pstats.Stats(pr, stream=buf).sort_stats("cumulative").print_stats(top)
    return {"report": buf.getvalue()}


def profile_memory(func) -> dict:
    """Run func tracking tracemalloc; return current/peak MB."""
    tracemalloc.start()
    func()
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"current_mb": round(current / (1024 * 1024), 3),
            "peak_mb": round(peak / (1024 * 1024), 3)}


def stress_test(func, workers: int = 8, per_worker: int = 100) -> dict:
    """Run func concurrently across threads; returns aggregate timing."""
    import threading
    errors: list[str] = []
    start = time.perf_counter()

    def _run():
        for _ in range(per_worker):
            try:
                func()
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))

    threads = [threading.Thread(target=_run) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - start
    total = workers * per_worker
    return {"workers": workers, "per_worker": per_worker, "total": total,
            "elapsed_s": round(elapsed, 4),
            "ops_per_sec": round(total / elapsed, 2) if elapsed else 0,
            "errors": len(errors)}


def scaling_probe(func, sizes=(10, 100, 1000)) -> list[dict]:
    """Measure per-call time at increasing input sizes (scaling test)."""
    out = []
    for n in sizes:
        r = benchmark(lambda: func(n), iterations=max(1, 1000 // max(n, 1)))
        r["size"] = n
        out.append(r)
    return out