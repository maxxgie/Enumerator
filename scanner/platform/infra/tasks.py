"""Distributed task queue and cron scheduler.

Backed by the database (default) so it survives restarts and coordinates
multiple workers; an optional Redis backend is used when ``redis`` is
importable and a URL is supplied. Cron uses a self-contained 5-field parser
(``min hour dom mon dow``) supporting ``*``, lists, ranges and ``*/n`` steps.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

try:  # optional real Redis backend
    import redis as _redis  # type: ignore
    _REDIS_AVAILABLE = True
except Exception:
    _redis = None  # type: ignore
    _REDIS_AVAILABLE = False


def _now() -> datetime:
    return datetime.now(UTC)


def retry_delay(attempt: int, base: float = 0.5, cap: float = 300.0) -> float:
    return min(base * (2 ** max(0, attempt - 1)), cap)


def parse_cron(expr: str) -> dict[str, set[int]]:
    """Parse a 5-field cron expression into allowed integer sets."""
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError("cron must have 5 fields: min hour dom mon dow")
    names = ("minute", "hour", "dom", "month", "dow")
    ranges = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))
    out: dict[str, set[int]] = {}
    for name, field, (lo, hi) in zip(names, parts, ranges, strict=False):
        allowed: set[int] = set()
        for token in field.split(","):
            step = 1
            if "/" in token:
                token, step_s = token.split("/", 1)
                step = int(step_s)
            if token == "*":
                start, end = lo, hi
            elif "-" in token:
                a, b = token.split("-", 1)
                start, end = int(a), int(b)
            else:
                start = end = int(token)
            if step <= 0:
                raise ValueError(f"invalid step in field {name}")
            allowed.update(range(start, end + 1, step))
        out[name] = allowed
    return out


def cron_matches(expr: str, when: datetime) -> bool:
    sets = parse_cron(expr)
    return (when.minute in sets["minute"] and when.hour in sets["hour"]
            and when.day in sets["dom"] and when.month in sets["month"]
            and when.weekday() in sets["dow"])


def next_cron_run(expr: str, after: datetime | None = None) -> datetime:
    """Return the next matching time strictly after ``after`` (minute grid)."""
    t = (after or _now()).replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = t + timedelta(days=366)
    while t <= limit:
        if cron_matches(expr, t):
            return t
        t += timedelta(minutes=1)
    raise ValueError("no run time within one year for cron: " + expr)


@dataclass
class TaskHandle:
    id: int
    name: str
    queue: str
    payload: dict
    attempt: int
    max_attempts: int


class TaskQueue:
    """Durable queue with priority, delayed run, retries and dead-lettering."""

    def __init__(self, db, backend: str = "db", redis_url: str | None = None):
        self.db = db
        self.backend = backend
        self._redis = None
        if backend == "redis":
            if not _REDIS_AVAILABLE:
                raise RuntimeError("redis backend requested but 'redis' not installed")
            self._redis = _redis.Redis.from_url(redis_url or "redis://localhost:6379")

    def enqueue(self, name: str, payload: dict | None = None,
                queue: str = "default", priority: int = 0,
                max_attempts: int = 3, run_at: str | None = None,
                program_id: int | None = None) -> int:
        if self._redis is not None:
            tid = int(self._redis.incr("tasks:seq"))
            data = json.dumps({"name": name, "payload": payload or {},
                               "queue": queue, "priority": priority,
                               "max_attempts": max_attempts,
                               "run_at": run_at or _now().isoformat()})
            self._redis.hset(f"tasks:{tid}", mapping={"data": data,
                                                      "status": "queued"})
            self._redis.rpush(f"tasks:queue:{queue}", tid)
            return tid
        return self.db.enqueue_task(name, payload, queue, priority,
                                    max_attempts, run_at, program_id=program_id)

    def claim(self, worker: str, queue: str = "default") -> TaskHandle | None:
        if self._redis is not None:
            raw = self._redis.lpop(f"tasks:queue:{queue}")
            if raw is None:
                return None
            tid = int(raw)
            data = json.loads(self._redis.hget(f"tasks:{tid}", "data") or "{}")
            self._redis.hset(f"tasks:{tid}", status="running", worker=worker)
            return TaskHandle(tid, data["name"], queue, data["payload"],
                              1, data.get("max_attempts", 3))
        row = self.db.claim_task(worker, queue)
        if row is None:
            return None
        return TaskHandle(row["id"], row["name"], row["queue"],
                          row["payload"], row["attempt"], row["max_attempts"])

    def complete(self, handle: TaskHandle, result: dict | None = None) -> None:
        if self._redis is not None:
            self._redis.hset(f"tasks:{handle.id}", status="done",
                             result=json.dumps(result or {}))
            return
        self.db.complete_task(handle.id, result)

    def fail(self, handle: TaskHandle, error: str) -> None:
        if self._redis is not None:
            self._redis.hset(f"tasks:{handle.id}", status="failed", error=error)
            return
        self.db.fail_task(handle.id, error,
                          retry=handle.attempt < handle.max_attempts)

    def stats(self) -> dict:
        if self._redis is not None:
            return {"backend": "redis"}
        return {"backend": "db", **self.db.task_stats()}

    def set_status(self, task_id: int, status: str) -> bool:
        if self._redis is not None:
            self._redis.hset(f"tasks:{task_id}", status=status)
            return True
        return self.db.set_task_status(task_id, status)


class Scheduler:
    """Cron scheduler that enqueues tasks when their schedule is due."""

    def __init__(self, queue: TaskQueue, db=None):
        self.queue = queue
        self.db = db or getattr(queue, "db", None)

    def add(self, name: str, cron: str, task_name: str,
            payload: dict | None = None) -> int:
        nxt = next_cron_run(cron)
        if self.db is not None:
            return self.db.add_schedule(name, cron, task_name, payload,
                                        nxt.isoformat())
        raise RuntimeError("scheduler requires a database-backed queue")

    def due(self, now: datetime | None = None) -> list[str]:
        if self.db is None:
            return []
        fired: list[str] = []
        for sch in self.db.list_schedules():
            if not sch["enabled"]:
                continue
            nxt = sch["next_run"]
            if nxt and datetime.fromisoformat(nxt) <= (now or _now()):
                raw_payload = sch.get("payload")
                if isinstance(raw_payload, dict):
                    payload = raw_payload
                elif raw_payload:
                    try:
                        payload = json.loads(raw_payload)
                    except (TypeError, ValueError):
                        payload = {}
                else:
                    payload = {}
                    get_schedule = getattr(self.db, "get_schedule", None)
                    if callable(get_schedule):
                        full = get_schedule(sch["name"])
                        if full and isinstance(full.get("payload"), dict):
                            payload = full["payload"]
                self.queue.enqueue(sch["task_name"], payload,
                                   priority=0)
                fired.append(sch["name"])
                self.db.mark_schedule_run(
                    sch["name"], next_cron_run(sch["cron"]).isoformat())
        return fired

    def tick(self) -> list[str]:
        return self.due()


class TaskWorker:
    """Runs queued tasks with a handler registry and retry/backoff."""

    def __init__(self, queue: TaskQueue, name: str = "worker-1",
                 handlers: dict[str, Callable[[dict], dict]] | None = None):
        self.queue = queue
        self.name = name
        self.handlers = handlers or {}

    def register(self, task_name: str, handler: Callable[[dict], dict]) -> None:
        self.handlers[task_name] = handler

    def run_once(self, queue: str = "default") -> bool:
        handle = self.queue.claim(self.name, queue)
        if handle is None:
            return False
        handler = self.handlers.get(handle.name)
        if handler is None:
            self.queue.fail(handle, f"no handler for task {handle.name}")
            return True
        try:
            result = handler(handle.payload)
            self.queue.complete(handle, result)
        except Exception as exc:
            self.queue.fail(handle, f"{type(exc).__name__}: {exc}")
            # retry/backoff is owned by the queue (fail_task requeues); the
            # previous in-process sleep was a no-op (min(delay, 0.0)).
        return True

    def run_forever(self, queue: str = "default", idle_sleep: float = 0.2,
                    max_idle: int | None = None) -> int:
        processed = 0
        idle = 0
        while True:
            if self.run_once(queue):
                processed += 1
                idle = 0
                continue
            idle += 1
            if max_idle is not None and idle >= max_idle:
                break
            time.sleep(idle_sleep)
        return processed