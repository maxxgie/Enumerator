"""Task Management Layer — generic task model, queue, lifecycle, and history.

Sits above the Worker Pool. Provides a structured way to represent,
store, submit, and track work before it is executed by workers.

Design principles
-----------------
- Task is a pure dataclass: no engine-specific fields.
- Queue is in-memory and thread-safe.
- State machine: CREATED -> QUEUED -> ASSIGNED -> RUNNING -> COMPLETED/FAILED/CANCELLED/TIMEOUT.
- Cancellation and timeout are supported.
- History is retained for later GUI/monitoring use.
- No hardcoded limits; all configurable via constructor.
- Engine-agnostic: no reference to any scanner engine.
"""

from __future__ import annotations

import threading
import time
import uuid
import traceback
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

# ---------------------------------------------------------------------------
# Task states
# ---------------------------------------------------------------------------

class TaskState(str, Enum):
    CREATED = "created"
    QUEUED = "queued"
    ASSIGNED = "assigned"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"


# ---------------------------------------------------------------------------
# Task model
# ---------------------------------------------------------------------------

@dataclass
class Task:
    """Generic task representation.

    Contains identity, execution info, state, runtime info, and result info.
    Engine implementations create Task instances and submit them to the
    TaskQueue; the Worker Pool executes them.
    """

    # -- Identity ------------------------------------------------------------

    task_id: str = field(default_factory=lambda: f"task-{uuid.uuid4().hex[:12]}")
    parent_task_id: Optional[str] = None
    scan_id: Optional[str] = None
    created_at: float = field(default_factory=time.monotonic)

    # -- Execution information -----------------------------------------------

    task_type: str = "generic"
    task_name: str = ""
    assigned_worker_type: str = "generic"
    callable: Optional[Callable[..., Any]] = None
    args: tuple = field(default_factory=tuple)
    kwargs: dict = field(default_factory=dict)
    configuration: dict = field(default_factory=dict)
    timeout: Optional[float] = None

    # -- State information ---------------------------------------------------

    state: TaskState = TaskState.CREATED
    retry_count: int = 0
    max_retries: int = 0

    # -- Runtime information -------------------------------------------------

    start_time: Optional[float] = None
    end_time: Optional[float] = None
    execution_duration: float = 0.0
    worker_id: Optional[str] = None

    # -- Result information --------------------------------------------------

    success: bool = False
    result: Any = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    error_details: Optional[str] = None
    logs: list[str] = field(default_factory=list)

    # -- Internal / query helpers --------------------------------------------

    @property
    def is_terminal(self) -> bool:
        return self.state in {
            TaskState.COMPLETED,
            TaskState.FAILED,
            TaskState.CANCELLED,
            TaskState.TIMEOUT,
        }

    @property
    def is_runnable(self) -> bool:
        return self.state in {TaskState.QUEUED, TaskState.ASSIGNED}

    def snapshot(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "parent_task_id": self.parent_task_id,
            "scan_id": self.scan_id,
            "created_at": self.created_at,
            "task_type": self.task_type,
            "task_name": self.task_name,
            "assigned_worker_type": self.assigned_worker_type,
            "state": self.state.value,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "execution_duration": self.execution_duration,
            "worker_id": self.worker_id,
            "success": self.success,
            "result": self.result,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "error_details": self.error_details,
            "logs": list(self.logs),
        }


# ---------------------------------------------------------------------------
# Task Queue (thread-safe, in-memory)
# ---------------------------------------------------------------------------

class TaskQueue:
    """Centralized thread-safe task queue.

    Responsibilities:
    - Add tasks (submit)
    - Retrieve tasks (worker request)
    - Check queue size
    - Remove cancelled tasks
    - Inspect queued tasks
    - Clear queues safely

    Does NOT execute tasks. Execution is the Worker Pool's responsibility.
    """

    def __init__(
        self,
        max_size: int = 0,
        default_timeout: float = 300.0,
        max_concurrent: int = 0,
    ):
        self.max_size = max(0, int(max_size))  # 0 = unbounded
        self._default_timeout = default_timeout
        self.max_concurrent = max(0, int(max_concurrent))  # 0 = unbounded
        self._lock = threading.RLock()
        self._tasks: dict[str, Task] = {}
        self._queue: list[str] = []  # FIFO order of task_ids
        self._index: dict[str, int] = {}  # task_id -> position in _queue
        self._created: int = 0
        self._history: list[dict[str, Any]] = []  # retained snapshots

    # -- submission --------------------------------------------------------

    def submit(self, task: Task) -> str:
        """Submit a task to the queue.

        Returns the task_id. Raises ValueError if queue is full.
        """
        with self._lock:
            if self.max_size > 0 and len(self._tasks) >= self.max_size:
                raise ValueError("task queue is full")
            tid = task.task_id
            self._tasks[tid] = task
            self._created += 1
            self._queue.append(tid)
            self._index[tid] = len(self._queue) - 1
            self._history.append(task.snapshot())
            if task.state != TaskState.QUEUED:
                task.state = TaskState.QUEUED
            # apply default timeout if none set
            if task.timeout is None:
                task.timeout = self._default_timeout
            return tid

    def submit_task(self, **kwargs: Any) -> str:
        """Convenience: create a Task from kwargs and submit it."""
        task = Task(**{k: v for k, v in kwargs.items() if k in Task.__dataclass_fields__})
        return self.submit(task)

    def submit_many(self, tasks: list[Task]) -> list[str]:
        """Submit multiple tasks at once. Returns list of task_ids."""
        ids = []
        for t in tasks:
            ids.append(self.submit(t))
        return ids

    # -- retrieval (worker request) ----------------------------------------

    def request_task(self, worker_id: str = "") -> Optional[Task]:
        """Return next task from the queue for a worker.

        Moves task from QUEUED -> ASSIGNED.
        Returns None if queue is empty.
        """
        with self._lock:
            if not self._queue:
                return None
            tid = self._queue.pop(0)
            for i, t in enumerate(self._queue):
                self._index[t] = i
            self._index.pop(tid, None)

            task = self._tasks.get(tid)
            if task is None:
                return self.request_task(worker_id)

            # transition QUEUED -> ASSIGNED
            task.state = TaskState.ASSIGNED
            task.worker_id = worker_id
            task.start_time = time.monotonic()
            return task

    def peek(self) -> Optional[Task]:
        """Peek at the next task without removing it."""
        with self._lock:
            if not self._queue:
                return None
            return self._tasks.get(self._queue[0])

    def peek_all(self) -> list[Task]:
        """Return all queued tasks (in order) without removing."""
        with self._lock:
            return [self._tasks[tid] for tid in self._queue if tid in self._tasks]

    # -- cancellation ------------------------------------------------------

    def cancel(self, task_id: str) -> bool:
        """Request cancellation of a task.

        Works on QUEUED, ASSIGNED, and RUNNING tasks.
        Returns True if cancellation was applied.
        """
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            if task.state in {
                TaskState.COMPLETED,
                TaskState.FAILED,
                TaskState.CANCELLED,
                TaskState.TIMEOUT,
            }:
                return False

            was_queued = task.state == TaskState.QUEUED
            task.state = TaskState.CANCELLED
            task.end_time = time.monotonic()
            task.execution_duration = (
                (task.end_time - task.start_time) if task.start_time else 0.0
            )
            task.success = False
            task.error_type = "cancelled"
            task.error_message = "task was cancelled"
            task.logs.append("task cancelled")
            self._history.append(task.snapshot())

            # remove from queue if still queued
            if was_queued and task_id in self._queue:
                self._queue.remove(task_id)
                self._index.pop(task_id, None)
                for i, t in enumerate(self._queue):
                    self._index[t] = i

            return True

    def cancel_all(self) -> int:
        """Cancel all non-terminal tasks. Returns count cancelled."""
        with self._lock:
            count = 0
            for tid, task in self._tasks.items():
                if task.state not in {
                    TaskState.COMPLETED,
                    TaskState.FAILED,
                    TaskState.CANCELLED,
                    TaskState.TIMEOUT,
                }:
                    task.state = TaskState.CANCELLED
                    task.end_time = time.monotonic()
                    task.execution_duration = (
                        (task.end_time - task.start_time) if task.start_time else 0.0
                    )
                    task.success = False
                    task.error_type = "cancelled"
                    task.error_message = "batch-cancelled"
                    task.logs.append("batch-cancelled")
                    self._history.append(task.snapshot())
                    count += 1
            # clear queue
            self._queue.clear()
            self._index.clear()
            return count

    # -- state transitions (called by worker / executor) --------------------

    def mark_running(self, task_id: str) -> bool:
        """Transition task from ASSIGNED to RUNNING."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None or task.state != TaskState.ASSIGNED:
                return False
            task.state = TaskState.RUNNING
            task.start_time = time.monotonic()
            return True

    def mark_completed(self, task_id: str, result: Any = None) -> bool:
        """Transition task to COMPLETED with result."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            task.state = TaskState.COMPLETED
            task.end_time = time.monotonic()
            task.execution_duration = (
                (task.end_time - task.start_time) if task.start_time else 0.0
            )
            task.success = True
            task.result = result
            task.error_type = None
            task.error_message = None
            task.logs.append("completed successfully")
            self._history.append(task.snapshot())
            return True

    def mark_failed(
        self,
        task_id: str,
        error: str,
        error_type: Optional[str] = None,
        error_details: Optional[str] = None,
    ) -> bool:
        """Transition task to FAILED with error info."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            task.state = TaskState.FAILED
            task.end_time = time.monotonic()
            task.execution_duration = (
                (task.end_time - task.start_time) if task.start_time else 0.0
            )
            task.success = False
            task.error_type = error_type or (error.split(":")[0] if ":" in error else error)
            task.error_message = error
            task.error_details = error_details
            task.logs.append(f"failed: {error}")
            self._history.append(task.snapshot())
            return True

    def mark_timeout(self, task_id: str) -> bool:
        """Transition task to TIMEOUT."""
        with self._lock:
            task = self._tasks.get(task_id)
            if task is None:
                return False
            task.state = TaskState.TIMEOUT
            task.end_time = time.monotonic()
            task.execution_duration = (
                (task.end_time - task.start_time) if task.start_time else 0.0
            )
            task.success = False
            task.error_type = "timeout"
            task.error_message = f"task timed out after {task.timeout}s"
            task.logs.append(f"timed out after {task.timeout}s")
            self._history.append(task.snapshot())
            return True

    # -- queries -----------------------------------------------------------

    def get(self, task_id: str) -> Optional[Task]:
        with self._lock:
            return self._tasks.get(task_id)

    def status_of(self, task_id: str) -> Optional[str]:
        t = self.get(task_id)
        return t.state.value if t else None

    def result_of(self, task_id: str) -> Any:
        t = self.get(task_id)
        return t.result if t else None

    def error_of(self, task_id: str) -> Optional[str]:
        t = self.get(task_id)
        return t.error_message if t else None

    def task_count(self) -> int:
        with self._lock:
            return len(self._tasks)

    def queued_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.QUEUED)

    def assigned_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.ASSIGNED)

    def running_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.RUNNING)

    def completed_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.COMPLETED)

    def failed_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.FAILED)

    def cancelled_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.CANCELLED)

    def timeout_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state == TaskState.TIMEOUT)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total": len(self._tasks),
                "queued": self.queued_count(),
                "assigned": self.assigned_count(),
                "running": self.running_count(),
                "completed": self.completed_count(),
                "failed": self.failed_count(),
                "cancelled": self.cancelled_count(),
                "timeout": self.timeout_count(),
                "max_size": self.max_size,
                "max_concurrent": self.max_concurrent,
            }

    def queue_size(self) -> int:
        with self._lock:
            return len(self._queue)

    # -- history -----------------------------------------------------------

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    def clear_history(self) -> None:
        with self._lock:
            self._history.clear()

    # -- control -----------------------------------------------------------

    def clear(self) -> None:
        """Remove all tasks from the queue (terminal tasks moved to history)."""
        with self._lock:
            for tid, task in self._tasks.items():
                if not task.is_terminal:
                    task.state = TaskState.CANCELLED
                    task.error_type = "queue-cleared"
                    task.error_message = "task removed from queue"
                    task.logs.append("removed from queue by clear()")
                    self._history.append(task.snapshot())
                else:
                    self._history.append(task.snapshot())
            self._tasks.clear()
            self._queue.clear()
            self._index.clear()

    def purge_completed(self) -> int:
        """Remove completed tasks, keep history. Returns count purged."""
        with self._lock:
            to_remove: list[str] = []
            for tid, task in self._tasks.items():
                if task.state == TaskState.COMPLETED:
                    self._history.append(task.snapshot())
                    to_remove.append(tid)
            for tid in to_remove:
                self._tasks.pop(tid, None)
                if tid in self._queue:
                    self._queue.remove(tid)
                self._index.pop(tid, None)
            for i, t in enumerate(self._queue):
                self._index[t] = i
            return len(to_remove)


# ---------------------------------------------------------------------------
# Task Executor (connects TaskQueue to Worker Pool)
# ---------------------------------------------------------------------------

class TaskExecutor:
    """Bridges TaskQueue and a WorkerPoolManager.

    Flow:
        Task Producer -> TaskQueue -> TaskExecutor -> WorkerPool -> Worker -> Execution

    The executor pulls tasks from the queue and dispatches them to the
    worker pool (non-blocking). Completion callbacks update task state.
    """

    def __init__(
        self,
        queue: TaskQueue,
        worker_pool: "WorkerPoolManager",
        worker_id: str = "task-executor",
    ):
        self.queue = queue
        self.worker_pool = worker_pool
        self.worker_id = worker_id
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._pending: dict[str, Task] = {}  # worker_task_id -> Task
        self._pending_lock = threading.Lock()

        # Register completion callbacks with worker pool
        self.worker_pool.on_task_complete(self._on_worker_complete)
        self.worker_pool.on_task_failed(self._on_worker_failed)

    def start(self) -> None:
        """Start the executor loop in a background thread."""
        if self._running:
            return
        self._running = True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run_loop, daemon=True, name=f"task-executor-{self.worker_id}"
        )
        self._thread.start()

    def stop(self, wait: bool = True) -> None:
        """Stop the executor loop."""
        self._stop.set()
        self._running = False
        if wait and self._thread is not None:
            self._thread.join(timeout=5.0)

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            # Respect max_concurrent limit
            with self._pending_lock:
                pending_count = len(self._pending)
            if self.queue.max_concurrent > 0 and pending_count >= self.queue.max_concurrent:
                time.sleep(0.05)
                continue

            # Check worker pool capacity
            stats = self.worker_pool.pool_stats()
            if stats["busy_workers"] >= stats["max_workers"] and pending_count > 0:
                time.sleep(0.05)
                continue

            task = self.queue.request_task(self.worker_id)
            if task is None:
                time.sleep(0.05)
                continue

            if task.state == TaskState.CANCELLED:
                continue

            # Submit to worker pool (non-blocking)
            try:
                def _run(t=task):
                    if t.callable is None:
                        raise RuntimeError("task has no callable")
                    return t.callable(*t.args, **t.kwargs)

                wtid = self.worker_pool.submit(
                    _run,
                    task_id=task.task_id,
                    worker_type=task.assigned_worker_type,
                    timeout=task.timeout,
                )
                self.queue.mark_running(task.task_id)
                with self._pending_lock:
                    self._pending[wtid] = task
            except Exception as exc:
                tb = traceback.format_exc()
                self.queue.mark_failed(
                    task.task_id,
                    f"{type(exc).__name__}: {exc}",
                    error_type=type(exc).__name__,
                    error_details=tb,
                )

    def _on_worker_complete(self, wtask: Any) -> None:
        with self._pending_lock:
            task = self._pending.pop(wtask.task_id, None)
        if task is None:
            return
        self.queue.mark_completed(task.task_id, result=wtask.result)

    def _on_worker_failed(self, wtask: Any) -> None:
        with self._pending_lock:
            task = self._pending.pop(wtask.task_id, None)
        if task is None:
            return
        if getattr(wtask, "status", "") == "timed_out":
            self.queue.mark_timeout(task.task_id)
        elif getattr(wtask, "status", "") == "cancelled":
            self.queue.cancel(task.task_id)
        else:
            self.queue.mark_failed(
                task.task_id,
                wtask.error or "unknown error",
                error_type="execution_error",
            )

    def submit_task(self, task: Task) -> str:
        """Submit a task to the queue and return its id."""
        return self.queue.submit(task)

    def submit(
        self,
        task_type: str = "generic",
        task_name: str = "",
        callable: Optional[Callable[..., Any]] = None,
        args: tuple = (),
        kwargs: dict = None,
        assigned_worker_type: str = "generic",
        timeout: Optional[float] = None,
        **extra: Any,
    ) -> str:
        """Convenience: create and submit a task in one call."""
        task = Task(
            task_type=task_type,
            task_name=task_name,
            callable=callable,
            args=args,
            kwargs=kwargs or {},
            assigned_worker_type=assigned_worker_type,
            timeout=timeout,
            **{k: v for k, v in extra.items() if k in Task.__dataclass_fields__},
        )
        return self.queue.submit(task)


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_task_queue(
    max_size: int = 0,
    default_timeout: float = 300.0,
    max_concurrent: int = 0,
) -> TaskQueue:
    return TaskQueue(
        max_size=max_size,
        default_timeout=default_timeout,
        max_concurrent=max_concurrent,
    )


def create_task_executor(
    queue: TaskQueue,
    worker_pool: "WorkerPoolManager",
    worker_id: str = "task-executor",
) -> TaskExecutor:
    return TaskExecutor(queue=queue, worker_pool=worker_pool, worker_id=worker_id)


# ---------------------------------------------------------------------------
# Export __all__
# ---------------------------------------------------------------------------

__all__ = [
    "TaskState",
    "Task",
    "TaskQueue",
    "TaskExecutor",
    "create_task_queue",
    "create_task_executor",
]
