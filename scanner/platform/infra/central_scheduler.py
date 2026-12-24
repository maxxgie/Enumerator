"""Centralized task scheduler and managed worker pool (engine-agnostic).

This module is an *additive* facade. It does not replace the existing
Assessment Execution Kernel (AEK) or the infra queues; it gives engines a
single, thread-safe entry point for submitting and running work with
dependency management, prioritisation, retries, cancellation, pause/resume
and live progress.

Design notes
------------
- All background execution for engines should go through :class:`TaskScheduler`.
- Handlers are plain callables registered per engine name. They may be sync
  or async; async handlers are driven with ``asyncio.run`` inside the worker.
- Dependencies are expressed as task ids; a task only starts once every
  dependency has completed successfully.
- The worker pool is a bounded :class:`concurrent.futures.ThreadPoolExecutor`.
  Per-engine concurrency limits are enforced with semaphores.
- State is protected by a single re-entrant lock plus per-task conditions;
  no nested blocking locks are taken.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
import contextlib
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

__all__ = [
    "Task",
    "TaskScheduler",
    "WorkerPool",
    "TaskStatus",
    "SchedulerEvent",
]


TaskStatus = str  # queued | ready | running | completed | failed | cancelled | blocked


@dataclass
class Task:
    id: str
    name: str
    engine: str
    payload: dict = field(default_factory=dict)
    priority: int = 0
    deps: list[str] = field(default_factory=list)
    timeout: float | None = None
    max_attempts: int = 3
    status: str = "queued"
    result: Any = None
    error: str | None = None
    attempts: int = 0
    created_at: float = field(default_factory=time.monotonic)
    started_at: float | None = None
    finished_at: float | None = None
    _retry_after: float | None = None


@dataclass
class SchedulerEvent:
    type: str
    task_id: str | None = None
    engine: str | None = None
    data: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.monotonic)


class WorkerPool:
    """Bounded thread pool with per-engine concurrency limits."""

    def __init__(self, max_workers: int = 8,
                 per_engine_limits: dict[str, int] | None = None):
        self.max_workers = max(1, int(max_workers))
        self._per_engine = dict(per_engine_limits or {})
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers, thread_name_prefix="csched")
        self._semaphores: dict[str, threading.Semaphore] = {}
        self._lock = threading.Lock()
        self._shutdown = False

    def semaphore_for(self, engine: str) -> threading.Semaphore:
        with self._lock:
            if engine not in self._semaphores:
                limit = self._per_engine.get(engine, self.max_workers)
                self._semaphores[engine] = threading.Semaphore(max(1, int(limit)))
            return self._semaphores[engine]

    def submit(self, fn: Callable[[], Any]) -> concurrent.futures.Future:
        if self._shutdown:
            raise RuntimeError("worker pool is shut down")
        return self._executor.submit(fn)

    def shutdown(self, wait: bool = True) -> None:
        self._shutdown = True
        self._executor.shutdown(wait=wait)


class TaskScheduler:
    """Engine-agnostic centralized task scheduler."""

    def __init__(self, *, max_workers: int = 8,
                 per_engine_limits: dict[str, int] | None = None,
                 on_event: Callable[[SchedulerEvent], None] | None = None):
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._tasks: dict[str, Task] = {}
        self._order: list[str] = []  # insertion order
        self._handlers: dict[str, Callable[[dict], Any]] = {}
        self._pool = WorkerPool(max_workers=max_workers,
                                per_engine_limits=per_engine_limits)
        self._on_event = on_event
        self._paused = False
        self._cancelled: set[str] = set()
        self._futures: dict[str, concurrent.futures.Future] = {}
        self._running = False
        self._stop_requested = False

    # -- registration ---------------------------------------------------------
    def register(self, engine: str, handler: Callable[[dict], Any]) -> None:
        with self._lock:
            self._handlers[engine] = handler

    def has_handler(self, engine: str) -> bool:
        with self._lock:
            return engine in self._handlers

    # -- submission -----------------------------------------------------------
    def submit(self, engine: str, payload: dict | None = None, *,
               name: str | None = None, priority: int = 0,
               deps: Iterable[str] | None = None,
               timeout: float | None = None,
               max_attempts: int = 3) -> str:
        if engine not in self._handlers:
            raise ValueError(f"no handler registered for engine {engine!r}")
        tid = uuid.uuid4().hex
        task = Task(
            id=tid, name=name or f"{engine}:{tid[:8]}",
            engine=engine, payload=dict(payload or {}),
            priority=int(priority), deps=list(deps or []),
            timeout=timeout, max_attempts=max(1, int(max_attempts))
        )
        # validate deps exist
        with self._lock:
            for d in task.deps:
                if d not in self._tasks:
                    raise ValueError(f"unknown dependency task id {d!r}")
            self._tasks[tid] = task
            self._order.append(tid)
        self._emit("task.submitted", tid, engine, {"priority": priority})
        self._maybe_transition_ready(task)
        return tid

    def _maybe_transition_ready(self, task: Task) -> None:
        with self._lock:
            if task.status != "queued":
                return
            if task._retry_after is not None and time.monotonic() < task._retry_after:
                return
            if all(self._tasks[d].status == "completed" for d in task.deps):
                task.status = "ready"
                self._cond.notify_all()

    # -- control --------------------------------------------------------------
    def pause(self) -> None:
        with self._lock:
            self._paused = True
        self._emit("scheduler.paused", None, None, {})

    def resume(self) -> None:
        with self._lock:
            self._paused = False
            self._cond.notify_all()
        self._emit("scheduler.resumed", None, None, {})

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            if task.status in ("completed", "failed", "cancelled"):
                return False
            self._cancelled.add(task_id)
            task.status = "cancelled"
            task.finished_at = time.monotonic()
            # cancel future if running
            fut = self._futures.get(task_id)
            if fut is not None:
                fut.cancel()
            self._cond.notify_all()
        self._emit("task.cancelled", task_id, task.engine, {})
        # propagate cancellation to dependents
        self._propagate_blocked(task_id)
        return True

    def _propagate_blocked(self, failed_id: str) -> None:
        with self._lock:
            for tid in self._order:
                t = self._tasks[tid]
                if failed_id in t.deps and t.status in ("queued", "ready"):
                    t.status = "blocked"
                    self._emit("task.blocked", tid, t.engine,
                               {"reason": f"dependency {failed_id}"})

    # -- running --------------------------------------------------------------
    def run(self, *, timeout: float | None = None,
            watchdog: bool = False) -> dict[str, Any]:
        """Run until all tasks terminal (or timeout). Returns summary."""
        deadline = (time.monotonic() + timeout) if timeout else None
        self._running = True
        self._stop_requested = False
        _watchdog_thread = None
        if watchdog:
            def _watch():
                while self._running and not self._stop_requested:
                    time.sleep(0.5)
                    now = time.monotonic()
                    with self._lock:
                        for tid, t in list(self._tasks.items()):
                            if t.status == "running" and t.started_at is not None:
                                limit = (t.timeout or 60.0) * 2
                                if now - t.started_at > limit:
                                    self._cancelled.add(tid)
            _watchdog_thread = threading.Thread(target=_watch, daemon=True)
            _watchdog_thread.start()
        try:
            while True:
                if self._stop_requested:
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    break
                # transition queued->ready where deps done
                with self._lock:
                    for tid in self._order:
                        self._maybe_transition_ready(self._tasks[tid])
                    ready = [self._tasks[tid] for tid in self._order
                             if self._tasks[tid].status == "ready"
                             and tid not in self._futures]
                    # pause handling
                    while self._paused and not self._stop_requested:
                        self._cond.wait(timeout=0.1)
                if not ready:
                    # check if any running
                    with self._lock:
                        running = [t for t in self._tasks.values()
                                   if t.status == "running"]
                        queued_or_ready = [t for t in self._tasks.values()
                                           if t.status in ("queued", "ready")]
                    if not running and not queued_or_ready:
                        break
                    time.sleep(0.05)
                    continue
                # dispatch ready tasks up to pool capacity
                for task in ready:
                    with self._lock:
                        if task.status != "ready" or task.id in self._futures:
                            continue
                        if self._paused:
                            break
                        task.status = "running"
                        task.started_at = time.monotonic()
                        task.attempts += 1
                    if task.status != "running":
                        continue
                    self._emit("task.started", task.id, task.engine,
                               {"attempt": task.attempts})
                    sem = self._pool.semaphore_for(task.engine)
                    fut = self._pool.submit(
                        self._run_task_wrapper(task, sem))
                    with self._lock:
                        self._futures[task.id] = fut
                    fut.add_done_callback(
                        lambda f, tid=task.id: self._on_future_done(tid, f))
                time.sleep(0.01)
        finally:
            self._running = False
            if _watchdog_thread is not None:
                _watchdog_thread.join(timeout=1.0)
        return self.summary()

    def _run_task_wrapper(self, task: Task, sem: threading.Semaphore):
        def _inner():
            with sem:
                if task.id in self._cancelled:
                    return None
                handler = None
                with self._lock:
                    handler = self._handlers.get(task.engine)
                if handler is None:
                    raise RuntimeError(f"no handler for {task.engine}")
                # timeout handling
                if task.timeout:
                    # run in a thread with timeout via future
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                        f = ex.submit(self._invoke_handler, handler, task)
                        try:
                            return f.result(timeout=task.timeout)
                        except concurrent.futures.TimeoutError:
                            f.cancel()
                            raise TimeoutError(
                                f"task {task.id} timed out after {task.timeout}s")
                return self._invoke_handler(handler, task)
        return _inner

    @staticmethod
    def _invoke_handler(handler, task: Task):
        res = handler(task.payload)
        if asyncio.iscoroutine(res):
            return asyncio.run(res)
        return res

    def _on_future_done(self, task_id: str, fut: concurrent.futures.Future) -> None:
        with self._lock:
            task = self._tasks.get(task_id)
            self._futures.pop(task_id, None)
            if task is None:
                return
            if task.id in self._cancelled:
                task.status = "cancelled"
                task.finished_at = time.monotonic()
                self._cond.notify_all()
                return
            try:
                result = fut.result()
            except Exception as exc:  # noqa: BLE001
                result = None
                err = f"{type(exc).__name__}: {exc}"
                task.error = err
                if task.attempts < task.max_attempts:
                    task.status = "queued"
                    task._retry_after = time.monotonic() + min(
                        30.0, 0.5 * (2 ** (task.attempts - 1)))
                    self._emit("task.retry", task_id, task.engine,
                               {"attempt": task.attempts, "error": err})
                else:
                    task.status = "failed"
                    task.finished_at = time.monotonic()
                    self._emit("task.failed", task_id, task.engine,
                               {"error": err})
                    self._propagate_blocked(task_id)
                self._cond.notify_all()
                return
            task.result = result
            task.status = "completed"
            task.finished_at = time.monotonic()
            self._emit("task.completed", task_id, task.engine, {})
            # transition dependents
            for tid in self._order:
                self._maybe_transition_ready(self._tasks[tid])
            self._cond.notify_all()

    def stop(self) -> None:
        self._stop_requested = True
        with self._lock:
            self._cond.notify_all()

    def request_cancel(self) -> None:
        """Request cancellation of the running schedule (Stop button)."""
        self._stop_requested = True
        with self._lock:
            self._cancelled.update(self._futures.keys())
            for fut in list(self._futures.values()):
                with contextlib.suppress(Exception):
                    fut.cancel()
            self._cond.notify_all()

    def shutdown(self, wait: bool = True) -> None:
        self.stop()
        self._pool.shutdown(wait=wait)

    # -- queries --------------------------------------------------------------
    def get(self, task_id: str) -> Task | None:
        with self._lock:
            return self._tasks.get(task_id)

    def status_of(self, task_id: str) -> str | None:
        t = self.get(task_id)
        return t.status if t else None

    def summary(self) -> dict[str, Any]:
        with self._lock:
            counts: dict[str, int] = defaultdict(int)
            for t in self._tasks.values():
                counts[t.status] += 1
            return {
                "total": len(self._tasks),
                "counts": dict(counts),
                "paused": self._paused,
            }

    def results(self) -> dict[str, Any]:
        with self._lock:
            return {tid: self._tasks[tid].result for tid in self._order
                    if self._tasks[tid].status == "completed"}

    def _emit(self, typ: str, task_id, engine, data) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(SchedulerEvent(type=typ, task_id=task_id,
                                          engine=engine, data=data))
        except Exception:
            pass
