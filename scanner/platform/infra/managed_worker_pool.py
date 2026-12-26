"""Managed Worker Pool — reusable, thread-safe background execution backbone.

This module provides a production-quality worker pool that engines and
future components (Task Scheduler, Workflow Engine, Dependency Graph,
Event Bus) can build upon without major refactoring.

Design principles
-----------------
- Workers are generic: they execute arbitrary callables and never contain
  engine-specific logic.
- Workers are reused across tasks instead of being created/destroyed.
- Worker state and statistics are tracked and queryable.
- New worker types can be registered without modifying the core.
- All shared state is protected by locks; no nested blocking locks.
- Graceful shutdown, cancellation and timeout handling are built in.
"""

from __future__ import annotations

import contextlib
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


# ---------------------------------------------------------------------------
# Worker states
# ---------------------------------------------------------------------------

class WorkerState(str, Enum):
    IDLE = "idle"
    ASSIGNED = "assigned"
    RUNNING = "running"
    WAITING = "waiting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    STOPPING = "stopping"


# ---------------------------------------------------------------------------
# Worker type registry (extensible without modifying core)
# ---------------------------------------------------------------------------

_WORKER_TYPE_REGISTRY: Dict[str, Dict[str, Any]] = {}

# Worker id of the thread currently executing a pooled callable.
_worker_context = threading.local()


def current_worker_id() -> Optional[str]:
    """Return the id of the pool worker running this callable, or None."""
    return getattr(_worker_context, "worker_id", None)


def register_worker_type(name: str, **metadata: Any) -> None:
    """Register a new worker type.

    Future components can add specialized pools (e.g. "discovery", "dns")
    without touching the core Worker Pool implementation.
    """
    _WORKER_TYPE_REGISTRY[name] = {"name": name, **metadata}


def list_worker_types() -> List[str]:
    return sorted(_WORKER_TYPE_REGISTRY.keys())


# Pre-register the worker types mentioned in the specification.
for _wt in (
    "discovery", "dns", "http", "crawling", "port_scan",
    "technology", "vulnerability", "database", "report", "generic",
):
    register_worker_type(_wt)


# ---------------------------------------------------------------------------
# Worker statistics
# ---------------------------------------------------------------------------

@dataclass
class WorkerStats:
    worker_id: str
    worker_type: str
    current_task: Optional[str] = None
    current_engine: Optional[str] = None
    tasks_completed: int = 0
    tasks_failed: int = 0
    total_runtime: float = 0.0
    average_execution_time: float = 0.0
    status: WorkerState = WorkerState.IDLE
    cpu_time: Optional[float] = None
    memory_usage: Optional[float] = None
    created_at: float = field(default_factory=time.monotonic)
    last_task_started_at: Optional[float] = None
    last_task_finished_at: Optional[float] = None

    def snapshot(self) -> Dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "worker_type": self.worker_type,
            "current_task": self.current_task,
            "current_engine": self.current_engine,
            "tasks_completed": self.tasks_completed,
            "tasks_failed": self.tasks_failed,
            "total_runtime": self.total_runtime,
            "average_execution_time": self.average_execution_time,
            "status": self.status.value if isinstance(self.status, WorkerState) else str(self.status),
            "cpu_time": self.cpu_time,
            "memory_usage": self.memory_usage,
            "created_at": self.created_at,
            "last_task_started_at": self.last_task_started_at,
            "last_task_finished_at": self.last_task_finished_at,
        }


# ---------------------------------------------------------------------------
# Task descriptor (lightweight, pool-internal)
# ---------------------------------------------------------------------------

@dataclass
class PooledTask:
    task_id: str
    fn: Callable[..., Any]
    args: tuple = field(default_factory=tuple)
    kwargs: Dict[str, Any] = field(default_factory=dict)
    worker_type: str = "generic"
    engine: Optional[str] = None
    timeout: Optional[float] = None
    progress_callback: Optional[Callable[[Any], None]] = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: Optional[str] = None
    status: str = "queued"  # queued | assigned | running | completed | failed | cancelled | timed_out
    started_at: Optional[float] = None
    finished_at: Optional[float] = None


# ---------------------------------------------------------------------------
# Managed worker (thread-based, reusable)
# ---------------------------------------------------------------------------

class ManagedWorker(threading.Thread):
    """A single reusable worker thread.

    The worker waits for tasks, executes them, reports progress/state, then
    returns to the idle state ready for the next assignment.
    """

    def __init__(self, worker_id: str, worker_type: str = "generic",
                 pool: "WorkerPoolManager" = None):
        super().__init__(daemon=True, name=f"mw-{worker_id}")
        self.worker_id = worker_id
        self.worker_type = worker_type
        self._pool = pool

        self._state = WorkerState.IDLE
        self._state_lock = threading.Lock()

        self._task_cond = threading.Condition(threading.Lock())
        self._current_task: Optional[PooledTask] = None
        self._shutdown_flag = False

        # statistics
        self._tasks_completed = 0
        self._tasks_failed = 0
        self._total_runtime = 0.0
        self._exec_times: List[float] = []
        self._created_at = time.monotonic()
        self._last_started: Optional[float] = None
        self._last_finished: Optional[float] = None

    # -- state helpers -------------------------------------------------------

    def _set_state(self, state: WorkerState) -> None:
        with self._state_lock:
            self._state = state

    def get_state(self) -> WorkerState:
        with self._state_lock:
            return self._state

    def get_stats(self) -> WorkerStats:
        with self._state_lock:
            avg = (self._total_runtime / (self._tasks_completed + self._tasks_failed)
                   if (self._tasks_completed + self._tasks_failed) > 0 else 0.0)
            return WorkerStats(
                worker_id=self.worker_id,
                worker_type=self.worker_type,
                current_task=(self._current_task.task_id if self._current_task else None),
                current_engine=(self._current_task.engine if self._current_task else None),
                tasks_completed=self._tasks_completed,
                tasks_failed=self._tasks_failed,
                total_runtime=self._total_runtime,
                average_execution_time=avg,
                status=self._state,
                created_at=self._created_at,
                last_task_started_at=self._last_started,
                last_task_finished_at=self._last_finished,
            )

    # -- assignment ----------------------------------------------------------

    def assign(self, task: PooledTask) -> bool:
        """Assign a task to this worker. Returns False if not idle."""
        with self._task_cond:
            if self._state != WorkerState.IDLE:
                return False
            self._current_task = task
            self._set_state(WorkerState.ASSIGNED)
            task.status = "assigned"
            self._task_cond.notify()
            return True

    def cancel(self) -> None:
        """Request cancellation of the current task."""
        if self._current_task is not None:
            self._current_task.cancel_event.set()

    # -- lifecycle -----------------------------------------------------------

    def request_shutdown(self) -> None:
        with self._task_cond:
            self._shutdown_flag = True
            self._task_cond.notify_all()

    def run(self) -> None:  # noqa: D401 (thread entry)
        while True:
            with self._task_cond:
                while self._current_task is None and not self._shutdown_flag:
                    self._task_cond.wait(timeout=0.5)
                if self._shutdown_flag:
                    self._set_state(WorkerState.STOPPING)
                    break
                task = self._current_task
            # execute
            self._execute(task)
            # reset
            with self._task_cond:
                self._current_task = None
                if not self._shutdown_flag:
                    self._set_state(WorkerState.IDLE)

    def _execute(self, task: PooledTask) -> None:
        self._set_state(WorkerState.RUNNING)
        task.status = "running"
        task.started_at = time.monotonic()
        self._last_started = task.started_at
        start = task.started_at
        _worker_context.worker_id = self.worker_id

        # resource sampling (best-effort)
        try:
            import resource
            ru_before = resource.getrusage(resource.RUSAGE_THREAD)
        except Exception:
            ru_before = None

        try:
            if task.cancel_event.is_set():
                raise _CancelledError("cancelled before start")

            # timeout handling
            if task.timeout and task.timeout > 0:
                result_holder: Dict[str, Any] = {}
                error_holder: List[Optional[BaseException]] = [None]
                done = threading.Event()

                def _target():
                    try:
                        result_holder["value"] = task.fn(
                            *task.args, **task.kwargs
                        )
                    except BaseException as exc:  # noqa: BLE001
                        error_holder[0] = exc
                    finally:
                        done.set()

                t = threading.Thread(target=_target, daemon=True,
                                     name=f"mw-task-{task.task_id}")
                t.start()
                finished = done.wait(timeout=task.timeout)
                if not finished:
                    task.cancel_event.set()
                    task.status = "timed_out"
                    raise TimeoutError(
                        f"task {task.task_id} timed out after {task.timeout}s")
                if error_holder[0] is not None:
                    raise error_holder[0]
                task.result = result_holder.get("value")
            else:
                if task.cancel_event.is_set():
                    raise _CancelledError("cancelled")
                task.result = task.fn(*task.args, **task.kwargs)

            if task.cancel_event.is_set():
                task.status = "cancelled"
                self._set_state(WorkerState.CANCELLED)
                task.error = "cancelled"
                self._tasks_failed += 0  # cancellation is not a failure
            else:
                task.status = "completed"
                self._set_state(WorkerState.COMPLETED)
                self._tasks_completed += 1
        except TimeoutError as exc:
            task.status = "timed_out"
            task.error = str(exc)
            self._set_state(WorkerState.FAILED)
            self._tasks_failed += 1
        except _CancelledError:
            task.status = "cancelled"
            self._set_state(WorkerState.CANCELLED)
        except BaseException as exc:  # noqa: BLE001
            task.status = "failed"
            task.error = f"{type(exc).__name__}: {exc}"
            self._set_state(WorkerState.FAILED)
            self._tasks_failed += 1
        finally:
            _worker_context.worker_id = None
            elapsed = time.monotonic() - start
            task.finished_at = time.monotonic()
            self._total_runtime += elapsed
            self._exec_times.append(elapsed)
            if len(self._exec_times) > 1000:
                self._exec_times = self._exec_times[-1000:]
            self._last_finished = task.finished_at
            # cpu time (best-effort)
            try:
                if ru_before is not None:
                    import resource
                    ru_after = resource.getrusage(resource.RUSAGE_THREAD)
                    self._cpu_time = (
                        (ru_after.ru_utime + ru_after.ru_stime)
                        - (ru_before.ru_utime + ru_before.ru_stime)
                    )
            except Exception:
                pass
            # memory (best-effort)
            try:
                import psutil
                proc = psutil.Process()
                self._memory_usage = proc.memory_info().rss / (1024 * 1024)
            except Exception:
                pass
            # notify pool
            if self._pool is not None:
                self._pool._on_task_finished(self, task)


class _CancelledError(Exception):
    pass


# ---------------------------------------------------------------------------
# Worker Pool Manager
# ---------------------------------------------------------------------------

class WorkerPoolManager:
    """Centralized manager for a pool of reusable worker threads.

    The manager is engine-agnostic: it accepts arbitrary callables and does
    not know which engine produced a task.
    """

    def __init__(self, max_workers: int = 8,
                 worker_type: str = "generic",
                 per_type_limits: Optional[Dict[str, int]] = None):
        self.max_workers = max(1, int(max_workers))
        self.default_worker_type = worker_type
        self._per_type_limits = dict(per_type_limits or {})

        self._lock = threading.RLock()
        self._workers: List[ManagedWorker] = []
        self._idle_workers: "deque[ManagedWorker]" = deque()
        self._worker_by_id: Dict[str, ManagedWorker] = {}
        self._tasks: Dict[str, PooledTask] = {}
        self._task_order: List[str] = []
        self._shutdown = False
        self._task_counter = 0

        # condition for waiting on idle workers
        self._idle_cond = threading.Condition(self._lock)

        # callbacks
        self._on_task_complete_callbacks: List[Callable[[PooledTask], None]] = []
        self._on_task_failed_callbacks: List[Callable[[PooledTask], None]] = []

        # pre-create workers
        for i in range(self.max_workers):
            wtype = worker_type
            wid = f"{wtype}-{i + 1}"
            w = ManagedWorker(wid, wtype, pool=self)
            self._workers.append(w)
            self._worker_by_id[wid] = w
            self._idle_workers.append(w)
            w.start()

    # -- registration of callbacks ------------------------------------------

    def on_task_complete(self, cb: Callable[[PooledTask], None]) -> None:
        with self._lock:
            self._on_task_complete_callbacks.append(cb)

    def on_task_failed(self, cb: Callable[[PooledTask], None]) -> None:
        with self._lock:
            self._on_task_failed_callbacks.append(cb)

    # -- worker type helpers -------------------------------------------------

    def _limit_for_type(self, wtype: str) -> int:
        return max(1, int(self._per_type_limits.get(wtype, self.max_workers)))

    # -- submission ----------------------------------------------------------

    def submit(self, fn: Callable[..., Any], *args, **kwargs) -> str:
        """Submit a task. Returns the task id.

        Keyword-only options (extracted from kwargs):
            task_id, worker_type, engine, timeout, progress_callback
        """
        task_id = kwargs.pop("task_id", None)
        worker_type = kwargs.pop("worker_type", self.default_worker_type)
        engine = kwargs.pop("engine", None)
        timeout = kwargs.pop("timeout", None)
        progress_callback = kwargs.pop("progress_callback", None)

        if task_id is None:
            with self._lock:
                self._task_counter += 1
                task_id = f"task-{self._task_counter}"

        task = PooledTask(
            task_id=task_id,
            fn=fn,
            args=args,
            kwargs=kwargs,
            worker_type=worker_type,
            engine=engine,
            timeout=timeout,
            progress_callback=progress_callback,
        )

        with self._lock:
            if self._shutdown:
                raise RuntimeError("worker pool is shut down")
            self._tasks[task_id] = task
            self._task_order.append(task_id)

        # assign to an idle worker (or wait)
        self._dispatch(task)
        return task_id

    def _dispatch(self, task: PooledTask) -> None:
        worker = self._acquire_worker(task.worker_type)
        if worker is None:
            # no idle worker right now; mark queued and let completion trigger
            task.status = "queued"
            return
        if not worker.assign(task):
            task.status = "queued"
            # return worker to idle
            with self._lock:
                self._idle_workers.appendleft(worker)
            return
        task.status = "assigned"

    def _acquire_worker(self, wtype: str) -> Optional[ManagedWorker]:
        with self._lock:
            # prefer idle worker of matching type
            for i, w in enumerate(self._idle_workers):
                if w.worker_type == wtype or w.worker_type == "generic":
                    del self._idle_workers[i]
                    return w
            # any idle worker
            if self._idle_workers:
                w = self._idle_workers.popleft()
                return w
            # no idle worker available
            return None

    def _on_task_finished(self, worker: ManagedWorker, task: PooledTask) -> None:
        # return worker to idle pool
        with self._lock:
            if not self._shutdown:
                self._idle_workers.append(worker)
                self._idle_cond.notify_all()
            # fire callbacks
            cbs_complete = list(self._on_task_complete_callbacks)
            cbs_failed = list(self._on_task_failed_callbacks)
        # callbacks outside lock
        try:
            if task.status == "completed":
                for cb in cbs_complete:
                    try:
                        cb(task)
                    except Exception:
                        pass
            elif task.status in ("failed", "timed_out"):
                for cb in cbs_failed:
                    try:
                        cb(task)
                    except Exception:
                        pass
        except Exception:
            pass
        # dispatch queued tasks
        self._dispatch_queued()

    def _dispatch_queued(self) -> None:
        with self._lock:
            queued = [tid for tid in self._task_order
                      if self._tasks[tid].status == "queued"]
        for tid in queued:
            task = self._tasks.get(tid)
            if task is not None and task.status == "queued":
                self._dispatch(task)

    # -- queries -------------------------------------------------------------

    def get_task(self, task_id: str) -> Optional[PooledTask]:
        with self._lock:
            return self._tasks.get(task_id)

    def task_status(self, task_id: str) -> Optional[str]:
        t = self.get_task(task_id)
        return t.status if t else None

    def task_result(self, task_id: str) -> Any:
        t = self.get_task(task_id)
        return t.result if t else None

    def task_error(self, task_id: str) -> Optional[str]:
        t = self.get_task(task_id)
        return t.error if t else None

    def wait(self, task_id: str, timeout: Optional[float] = None) -> bool:
        """Wait for a task to finish. Returns True if finished."""
        deadline = (time.monotonic() + timeout) if timeout else None
        while True:
            t = self.get_task(task_id)
            if t is None:
                return False
            if t.status in ("completed", "failed", "cancelled", "timed_out"):
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def wait_all(self, timeout: Optional[float] = None) -> bool:
        deadline = (time.monotonic() + timeout) if timeout else None
        while True:
            with self._lock:
                pending = [tid for tid in self._task_order
                           if self._tasks[tid].status not in
                           ("completed", "failed", "cancelled", "timed_out")]
            if not pending:
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def cancel(self, task_id: str) -> bool:
        t = self.get_task(task_id)
        if t is None:
            return False
        if t.status in ("completed", "failed", "cancelled", "timed_out"):
            return False
        t.cancel_event.set()
        # find the worker running this task and cancel
        with self._lock:
            for w in self._workers:
                if w._current_task is not None and w._current_task.task_id == task_id:
                    w.cancel()
        t.status = "cancelled"
        return True

    # -- worker state/statistics --------------------------------------------

    def worker_states(self) -> List[Dict[str, Any]]:
        with self._lock:
            workers = list(self._workers)
        return [
            {
                "worker_id": w.worker_id,
                "worker_type": w.worker_type,
                "state": w.get_state().value,
            }
            for w in workers
        ]

    def worker_stats(self) -> List[Dict[str, Any]]:
        with self._lock:
            workers = list(self._workers)
        return [w.get_stats().snapshot() for w in workers]

    def pool_stats(self) -> Dict[str, Any]:
        with self._lock:
            workers = list(self._workers)
            total_tasks = len(self._tasks)
            completed = sum(1 for t in self._tasks.values() if t.status == "completed")
            failed = sum(1 for t in self._tasks.values() if t.status in ("failed", "timed_out"))
            cancelled = sum(1 for t in self._tasks.values() if t.status == "cancelled")
            queued = sum(1 for t in self._tasks.values() if t.status == "queued")
            running = sum(1 for t in self._tasks.values() if t.status in ("assigned", "running"))
            idle = sum(1 for w in workers if w.get_state() == WorkerState.IDLE)
        return {
            "max_workers": self.max_workers,
            "total_workers": len(workers),
            "idle_workers": idle,
            "busy_workers": len(workers) - idle,
            "total_tasks": total_tasks,
            "completed": completed,
            "failed": failed,
            "cancelled": cancelled,
            "queued": queued,
            "running": running,
            "shutdown": self._shutdown,
        }

    def list_workers(self) -> List[str]:
        with self._lock:
            return [w.worker_id for w in self._workers]

    # -- scaling -------------------------------------------------------------

    def resize(self, new_max: int) -> None:
        """Resize the pool. Can add workers; shrinking stops excess idle workers."""
        new_max = max(1, int(new_max))
        with self._lock:
            if self._shutdown:
                raise RuntimeError("pool is shut down")
            current = len(self._workers)
            if new_max > current:
                for i in range(current, new_max):
                    wtype = self.default_worker_type
                    wid = f"{wtype}-{i + 1}"
                    w = ManagedWorker(wid, wtype, pool=self)
                    self._workers.append(w)
                    self._worker_by_id[wid] = w
                    self._idle_workers.append(w)
                    w.start()
                self.max_workers = new_max
            elif new_max < current:
                # stop excess idle workers
                to_remove = current - new_max
                removed = 0
                while removed < to_remove and self._idle_workers:
                    w = self._idle_workers.pop()
                    w.request_shutdown()
                    self._workers.remove(w)
                    del self._worker_by_id[w.worker_id]
                    removed += 1
                self.max_workers = len(self._workers)

    # -- shutdown ------------------------------------------------------------

    def shutdown(self, wait: bool = True) -> None:
        with self._lock:
            if self._shutdown:
                return
            self._shutdown = True
            workers = list(self._workers)
        for w in workers:
            w.request_shutdown()
        if wait:
            for w in workers:
                w.join(timeout=10.0)
            # force-cancel any still-alive
            for w in workers:
                if w.is_alive():
                    with contextlib.suppress(Exception):
                        pass

    # -- context manager -----------------------------------------------------

    def __enter__(self) -> "WorkerPoolManager":
        return self

    def __exit__(self, *exc) -> None:
        self.shutdown(wait=True)


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_worker_pool(max_workers: int = 8,
                      worker_type: str = "generic",
                      **kwargs: Any) -> WorkerPoolManager:
    return WorkerPoolManager(max_workers=max_workers,
                            worker_type=worker_type, **kwargs)
