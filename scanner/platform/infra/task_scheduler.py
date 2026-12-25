"""Task Scheduler Layer — coordinates Task Queue and Worker Pool.

The scheduler sits between the Task Queue and Worker Pool. It is responsible
for monitoring queue state, dispatching tasks to workers, enforcing
concurrency limits, handling prioritization, retries, and timeouts.

Engine-agnostic: no reference to any scanner engine.
"""

from __future__ import annotations

import logging
import threading

logger = logging.getLogger("enumerator.infra.task_scheduler")

# Lazy import to avoid circular dependencies
try:
    from .task_layer import Task, TaskQueue
except ImportError:
    Task = None  # type: ignore
    TaskQueue = None  # type: ignore
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

# ---------------------------------------------------------------------------
# Task priority levels
# ---------------------------------------------------------------------------

class TaskPriority(int, Enum):
    CRITICAL = 0
    HIGH = 1
    NORMAL = 2
    LOW = 3
    BACKGROUND = 4


# ---------------------------------------------------------------------------
# Scheduler state
# ---------------------------------------------------------------------------

class SchedulerState(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    SHUTDOWN = "shutdown"


# ---------------------------------------------------------------------------
# Scheduler event
# ---------------------------------------------------------------------------

@dataclass
class SchedulerEvent:
    type: str
    task_id: Optional[str] = None
    data: dict = field(default_factory=dict)
    ts: float = field(default_factory=time.monotonic)


# ---------------------------------------------------------------------------
# Scheduler configuration
# ---------------------------------------------------------------------------

@dataclass
class SchedulerConfig:
    default_timeout: float = 300.0
    max_concurrent_tasks: int = 0  # 0 = unbounded
    max_retries: int = 3
    retry_base_delay: float = 1.0
    retry_cap_delay: float = 60.0

    def __post_init__(self):
        self.max_concurrent_tasks = max(0, int(self.max_concurrent_tasks))
        self.max_retries = max(0, int(self.max_retries))
        self.retry_base_delay = max(0.0, self.retry_base_delay)
        self.retry_cap_delay = max(self.retry_base_delay, self.retry_cap_delay)


# ---------------------------------------------------------------------------
# Task Scheduler
# ---------------------------------------------------------------------------

class TaskScheduler:
    """Central scheduler coordinating TaskQueue and WorkerPoolManager.

    The scheduler runs a dispatch loop that:
    1. Checks queue for available tasks
    2. Checks worker pool for available capacity
    3. Dispatches tasks to the worker pool
    4. Monitors completion/failure/timeout
    5. Handles retries and cancellations
    """

    def __init__(
        self,
        queue: "TaskQueue",
        worker_pool: "WorkerPoolManager",
        config: Optional[SchedulerConfig] = None,
        on_event: Optional[Callable[[SchedulerEvent], None]] = None,
        config_manager: Any = None,
    ):
        self.queue = queue
        self.worker_pool = worker_pool
        self.config = config or SchedulerConfig()
        self._on_event = on_event
        self._config_manager = config_manager

        # Read scheduler settings from config manager if available
        if self._config_manager is not None:
            self._load_config_settings()
            # Register change listener for dynamic updates
            self._register_config_listener()

    def _load_config_settings(self) -> None:
        """Load scheduler settings from the config manager."""
        if self._config_manager is None:
            return
        try:
            self.config.max_concurrent_tasks = int(
                self._config_manager.get("scheduler.max_concurrent_tasks", self.config.max_concurrent_tasks)
            )
            self.config.max_retries = int(
                self._config_manager.get("scheduler.max_retries", self.config.max_retries)
            )
            self.config.retry_base_delay = float(
                self._config_manager.get("scheduler.retry_base_delay", self.config.retry_base_delay)
            )
            self.config.retry_cap_delay = float(
                self._config_manager.get("scheduler.retry_cap_delay", self.config.retry_cap_delay)
            )
            self.config.default_timeout = float(
                self._config_manager.get("scheduler.default_timeout", self.config.default_timeout)
            )
        except Exception:
            pass

    def _register_config_listener(self) -> None:
        """Register a listener to re-apply settings when config changes."""
        if self._config_manager is None:
            return
        try:
            self._config_manager.on_change("scheduler.max_concurrent_tasks", self._on_config_changed)
            self._config_manager.on_change("scheduler.max_retries", self._on_config_changed)
            self._config_manager.on_change("scheduler.retry_base_delay", self._on_config_changed)
            self._config_manager.on_change("scheduler.retry_cap_delay", self._on_config_changed)
            self._config_manager.on_change("scheduler.default_timeout", self._on_config_changed)
            self._config_manager.on_change("*", self._on_config_changed)
        except Exception:
            pass

    def _on_config_changed(self, key: str, old_value: Any, new_value: Any) -> None:
        """Re-apply scheduler settings when config changes."""
        self._load_config_settings()


        # locking
        self._lock = threading.RLock()
        self._scheduler_lock = threading.Lock()

        # state
        self._state = SchedulerState.IDLE
        self._running = False
        self._stop_requested = False
        self._dispatch_thread: Optional[threading.Thread] = None

        # statistics
        self._stats: Dict[str, Any] = {
            "tasks_submitted": 0,
            "tasks_completed": 0,
            "tasks_failed": 0,
            "tasks_cancelled": 0,
            "tasks_timed_out": 0,
            "retries_triggered": 0,
            "dispatch_cycles": 0,
        }
        self._start_time = time.monotonic()

        # pending tracking: task_id -> dict with task, attempt, wtask_id
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._pending_lock = threading.Lock()

        # callbacks registered with worker pool
        self._registered = False

    # -- event emission ------------------------------------------------------

    def _emit(self, event_type: str, data: dict | None = None) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(SchedulerEvent(type=event_type, data=data or {}))
        except Exception:
            pass

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Start the scheduler dispatch loop."""
        with self._scheduler_lock:
            if self._running:
                return
            self._running = True
            self._stop_requested = False
            self._state = SchedulerState.RUNNING
        # register callbacks with worker pool
        if not self._registered:
            self.worker_pool.on_task_complete(self._on_worker_complete)
            self.worker_pool.on_task_failed(self._on_worker_failed)
            self._registered = True
        self._emit("scheduler.started", {"state": self._state.value})
        # start dispatch thread
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop, daemon=True, name="task-scheduler-dispatch"
        )
        self._dispatch_thread.start()

    def stop(self, wait: bool = True) -> None:
        """Stop the scheduler."""
        with self._scheduler_lock:
            if not self._running:
                return
            self._stop_requested = True
            self._state = SchedulerState.STOPPING
        self._emit("scheduler.stopping", {"state": self._state.value})
        if wait and self._dispatch_thread is not None:
            self._dispatch_thread.join(timeout=10.0)
        with self._scheduler_lock:
            self._state = SchedulerState.SHUTDOWN
            self._running = False
        self._emit("scheduler.shutdown", {"state": self._state.value})

    def pause(self) -> None:
        with self._scheduler_lock:
            if self._state == SchedulerState.RUNNING:
                self._state = SchedulerState.PAUSED
                self._emit("scheduler.paused", {"state": self._state.value})

    def resume(self) -> None:
        with self._scheduler_lock:
            if self._state == SchedulerState.PAUSED:
                self._state = SchedulerState.RUNNING
                self._emit("scheduler.resumed", {"state": self._state.value})

    def cancel(self, task_id: str) -> bool:
        """Cancel a task by id."""
        result = self.queue.cancel(task_id)
        if result:
            with self._pending_lock:
                pending = self._pending.pop(task_id, None)
            if pending is not None:
                wtask_id = pending.get("wtask_id")
                if wtask_id is not None:
                    self.worker_pool.cancel(wtask_id)
            with self._lock:
                self._stats["tasks_cancelled"] += 1
            logger.info("task cancelled: %s", task_id)
            self._emit("task.cancelled", {"task_id": task_id})
            self._maybe_dispatch()
        return result

    def state(self) -> SchedulerState:
        with self._scheduler_lock:
            return self._state

    # -- worker pool callbacks -----------------------------------------------

    def _on_worker_complete(self, wtask: Any) -> None:
        """Called when a worker pool task completes."""
        task_id = getattr(wtask, "task_id", None)
        result = getattr(wtask, "result", None)
        with self._pending_lock:
            pending = self._pending.pop(task_id, None)
        if pending is None:
            return
        task = pending["task"]
        self._complete_task(task, result)
        self._maybe_dispatch()

    def _on_worker_failed(self, wtask: Any) -> None:
        """Called when a worker pool task fails or times out."""
        task_id = getattr(wtask, "task_id", None)
        status = getattr(wtask, "status", "failed")
        error = getattr(wtask, "error", "unknown error")
        with self._pending_lock:
            pending = self._pending.pop(task_id, None)
        if pending is None:
            return
        task = pending["task"]
        if status == "timed_out":
            self._handle_timeout(task)
        else:
            self._handle_failure(task, error)
        self._maybe_dispatch()

    # -- task lifecycle ------------------------------------------------------

    def _complete_task(self, task: "Task", result: Any) -> None:
        """Mark task as completed."""
        self.queue.mark_completed(task.task_id, result=result)
        with self._lock:
            self._stats["tasks_completed"] += 1
        logger.info("task completed: %s", task.task_id)
        self._emit("task.completed", {"task_id": task.task_id, "result": result})

    def _handle_failure(self, task: "Task", error: str) -> None:
        """Handle task failure with retry logic."""
        task.retry_count = getattr(task, "retry_count", 0) + 1
        max_retries = getattr(task, "max_retries", 0)
        if task.retry_count <= max_retries:
            # retry
            delay = min(
                self.config.retry_cap_delay,
                self.config.retry_base_delay * (2 ** (task.retry_count - 1)),
            )
            task._retry_after = time.monotonic() + delay
            self.queue.submit(task)  # re-queue
            with self._lock:
                self._stats["retries_triggered"] += 1
            logger.warning("retry triggered: %s (attempt %d/%d)", task.task_id, task.retry_count, max_retries)
            self._emit("retry.triggered", {
                "task_id": task.task_id,
                "attempt": task.retry_count,
                "max_retries": max_retries,
                "delay": delay,
                "error": error,
            })
        else:
            # final failure
            self.queue.mark_failed(task.task_id, error, error_type="execution_error")
            with self._lock:
                self._stats["tasks_failed"] += 1
            logger.error("task failed: %s: %s", task.task_id, error)
            self._emit("task.failed", {"task_id": task.task_id, "error": error})

    def _handle_timeout(self, task: "Task") -> None:
        """Handle task timeout."""
        self.queue.mark_timeout(task.task_id)
        with self._lock:
            self._stats["tasks_timed_out"] += 1
        logger.warning("task timed out: %s", task.task_id)
        self._emit("task.timed_out", {"task_id": task.task_id})

    # -- dispatch logic ------------------------------------------------------

    def _maybe_dispatch(self) -> None:
        """Try to dispatch tasks from queue to worker pool."""
        if not self._state_allowed():
            return
        # check concurrency limit
        with self._pending_lock:
            pending_count = len(self._pending)
        if self.config.max_concurrent_tasks > 0 and pending_count >= self.config.max_concurrent_tasks:
            return
        # check worker pool capacity
        stats = self.worker_pool.pool_stats()
        if stats["busy_workers"] >= stats["max_workers"] and pending_count > 0:
            return
        # request next task from queue
        task = self.queue.request_task(self._scheduler_id())
        if task is None:
            return
        # check if task is cancelled
        if task.state.value == "cancelled":
            return
        # check retry delay
        retry_after = getattr(task, "_retry_after", None)
        if retry_after is not None and time.monotonic() < retry_after:
            # not ready yet; re-queue
            self.queue.submit(task)
            return
        # submit to worker pool
        try:
            worker_type = getattr(task, "assigned_worker_type", "generic") or "generic"

            def _execute(t=task):
                # mark as running
                self.queue.mark_running(t.task_id)
                # execute callable
                if t.callable is None:
                    raise RuntimeError("task has no callable")
                return t.callable(*t.args, **t.kwargs)

            wtid = self.worker_pool.submit(
                _execute,
                task_id=task.task_id,
                worker_type=worker_type,
                timeout=task.timeout or self.config.default_timeout,
            )
            with self._pending_lock:
                self._pending[task.task_id] = {
                    "task": task,
                    "attempt": getattr(task, "retry_count", 0),
                    "wtask_id": wtid,
                }
            logger.info("task assigned: %s -> %s", task.task_id, worker_type)
            self._emit("task.assigned", {"task_id": task.task_id, "worker_type": worker_type})
        except Exception as exc:
            self.queue.mark_failed(task.task_id, f"{type(exc).__name__}: {exc}")
            with self._lock:
                self._stats["tasks_failed"] += 1
        # try next task
        self._maybe_dispatch()

    def _scheduler_id(self) -> str:
        return f"task-scheduler-{id(self)}"

    def _state_allowed(self) -> bool:
        """Check if scheduler can dispatch."""
        with self._scheduler_lock:
            if self._state not in (SchedulerState.RUNNING, SchedulerState.PAUSED):
                return False
            if self._stop_requested:
                return False
        return True

    def _dispatch_loop(self) -> None:
        """Main dispatch loop."""
        while True:
            with self._scheduler_lock:
                if self._stop_requested:
                    break
            time.sleep(0.05)
            if self._state_allowed():
                self._maybe_dispatch()

    # -- public API ----------------------------------------------------------

    def submit_task(self, task: "Task") -> str:
        """Submit a task to the scheduler."""
        tid = self.queue.submit(task)
        with self._lock:
            self._stats["tasks_submitted"] += 1
        logger.info("task submitted: %s", tid)
        self._emit("task.submitted", {"task_id": tid})
        self._maybe_dispatch()
        return tid

    def submit(
        self,
        task_type: str = "generic",
        task_name: str = "",
        callable: Optional[Callable[..., Any]] = None,
        args: tuple = (),
        kwargs: dict = None,
        assigned_worker_type: str = "generic",
        timeout: Optional[float] = None,
        max_retries: Optional[int] = None,
        priority: int = TaskPriority.NORMAL,
        **extra: Any,
    ) -> str:
        """Convenience: create and submit a task."""
        task = Task(
            task_type=task_type,
            task_name=task_name,
            callable=callable,
            args=args,
            kwargs=kwargs or {},
            assigned_worker_type=assigned_worker_type,
            timeout=timeout,
            max_retries=max_retries if max_retries is not None else self.config.max_retries,
            **{k: v for k, v in extra.items() if k in Task.__dataclass_fields__},
        )
        return self.submit_task(task)

    # -- queries -------------------------------------------------------------

    def get_task(self, task_id: str) -> Optional["Task"]:
        return self.queue.get(task_id)

    def status_of(self, task_id: str) -> Optional[str]:
        return self.queue.status_of(task_id)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            base = dict(self._stats)
        try:
            qstats = self.queue.stats()
            base.update({f"queue_{k}": v for k, v in qstats.items()})
        except Exception:
            pass
        try:
            wstats = self.worker_pool.pool_stats()
            base.update({f"worker_{k}": v for k, v in wstats.items()})
        except Exception:
            pass
        with self._pending_lock:
            base["running_tasks"] = len(self._pending)
        base["scheduler_state"] = self._state.value
        base["uptime"] = time.monotonic() - self._start_time
        return base

    def running_task_ids(self) -> List[str]:
        with self._pending_lock:
            return list(self._pending.keys())

    # -- context manager -----------------------------------------------------

    def __enter__(self) -> "TaskScheduler":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop(wait=True)


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_task_scheduler(
    queue: "TaskQueue",
    worker_pool: "WorkerPoolManager",
    config: Optional[SchedulerConfig] = None,
    on_event: Optional[Callable[[SchedulerEvent], None]] = None,
    config_manager: Any = None,
) -> "TaskScheduler":
    return TaskScheduler(queue=queue, worker_pool=worker_pool, config=config, on_event=on_event, config_manager=config_manager)


# ---------------------------------------------------------------------------
# Export __all__
# ---------------------------------------------------------------------------

__all__ = [
    "TaskScheduler",
    "SchedulerState",
    "SchedulerConfig",
    "SchedulerEvent",
    "TaskPriority",
    "create_task_scheduler",
]
