"""Tests for the Task Scheduler Layer."""

from __future__ import annotations

import time

from scanner.platform.infra.managed_worker_pool import WorkerPoolManager
from scanner.platform.infra.task_layer import TaskQueue, Task
from scanner.platform.infra.task_scheduler import (
    TaskScheduler,
    SchedulerState,
    SchedulerConfig,
    create_task_scheduler,
)


def test_basic_execution():
    """Task submitted -> queued -> assigned -> completed."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    t = Task(
        task_type="compute",
        task_name="compute-1",
        callable=lambda x: x + 1,
        args=(42,),
    )
    tid = scheduler.submit_task(t)

    scheduler.start()
    time.sleep(2)

    status = queue.status_of(tid)
    result = queue.result_of(tid)
    assert status == "completed", f"Expected completed, got {status}"
    assert result == 43, f"Expected 43, got {result}"

    scheduler.stop()
    pool.shutdown()


def test_multiple_workers():
    """Many tasks distributed across multiple workers."""
    queue = TaskQueue(max_size=200, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=4)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    for i in range(20):
        t = Task(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=lambda x: x * 2,
            args=(i,),
            timeout=5.0,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(5)

    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 20, f"Expected 20 completed, got {completed}"

    scheduler.stop()
    pool.shutdown()


def test_failure_handling():
    """Task failure captured, no crash."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    config = SchedulerConfig(max_retries=0)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool, config=config)

    def failing_fn(x):
        raise RuntimeError("boom")

    for i in range(3):
        t = Task(
            task_type="failure-test",
            task_name=f"fail-{i}",
            callable=failing_fn,
            args=(i,),
            max_retries=0,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(3)

    failed_count = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "failed"
    )
    assert failed_count == 3, f"Expected 3 failures, got {failed_count}"

    scheduler.stop()
    pool.shutdown()


def test_retry():
    """Failed task retried, eventually succeeds."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    fail_count = [0]

    def flaky_fn(x):
        fail_count[0] += 1
        if fail_count[0] < 3:
            raise RuntimeError(f"fail {fail_count[0]}")
        return "success"

    t = Task(
        task_type="retry-test",
        task_name="retry-test",
        callable=flaky_fn,
        args=(1,),
        max_retries=5,
    )
    scheduler.submit_task(t)

    scheduler.start()
    time.sleep(5)

    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 1, f"Expected 1 completed, got {completed}"
    stats = scheduler.stats()
    assert stats["retries_triggered"] == 2, f"Expected 2 retries, got {stats['retries_triggered']}"

    scheduler.stop()
    pool.shutdown()


def test_timeout():
    """Task exceeding timeout marked as timed out."""
    queue = TaskQueue(max_size=100, default_timeout=5.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    def slow_fn(x):
        time.sleep(10)
        return x

    for i in range(3):
        t = Task(
            task_type="timeout-test",
            task_name=f"timeout-{i}",
            callable=slow_fn,
            args=(i,),
            timeout=0.5,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(3)

    timeout_count = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "timeout"
    )
    assert timeout_count == 3, f"Expected 3 timeouts, got {timeout_count}"

    scheduler.stop()
    pool.shutdown()


def test_concurrent_access():
    """Thread safety with concurrent submissions."""
    queue = TaskQueue(max_size=500, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=8)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    import threading

    def submit_batch(batch_id):
        for i in range(20):
            t = Task(
                task_type="concurrent",
                task_name=f"batch-{batch_id}-{i}",
                callable=lambda x: x + 1,
                args=(i,),
            )
            scheduler.submit_task(t)

    threads = [threading.Thread(target=submit_batch, args=(n,)) for n in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert queue.task_count() == 200, f"Expected 200 tasks, got {queue.task_count()}"

    scheduler.start()
    time.sleep(15)

    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 200, f"Expected 200 completed, got {completed}"

    scheduler.stop()
    pool.shutdown()


def test_pause_resume():
    """Pause stops dispatch, resume continues."""
    queue = TaskQueue(max_size=100, default_timeout=30.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    def slow_task(x):
        time.sleep(2)
        return x

    for i in range(8):
        t = Task(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=slow_task,
            args=(i,),
            timeout=10.0,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(0.3)
    scheduler.pause()
    assert scheduler.state() == SchedulerState.PAUSED
    time.sleep(3)
    completed_before = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed_before <= 2, f"Expected at most 2 completed while paused, got {completed_before}"
    scheduler.resume()
    assert scheduler.state() == SchedulerState.RUNNING
    time.sleep(8)
    completed_after = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed_after == 8, f"Expected 8 completed, got {completed_after}"

    scheduler.stop()
    pool.shutdown()


def test_cancellation():
    """Task cancellation works."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    def slow_task(x):
        time.sleep(5)
        return x

    task_ids = []
    for i in range(4):
        t = Task(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=slow_task,
            args=(i,),
            timeout=10.0,
        )
        tid = scheduler.submit_task(t)
        task_ids.append(tid)

    scheduler.start()
    time.sleep(1)

    # Cancel first 2 tasks
    cancelled = 0
    for tid in task_ids[:2]:
        result = scheduler.cancel(tid)
        if result:
            cancelled += 1

    assert cancelled == 2, f"Expected 2 cancelled, got {cancelled}"
    for tid in task_ids[:2]:
        assert queue.status_of(tid) == "cancelled"

    scheduler.stop()
    pool.shutdown()


def test_context_manager():
    """Context manager starts and stops scheduler."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)

    with TaskScheduler(queue=queue, worker_pool=pool) as scheduler:
        for i in range(4):
            t = Task(
                task_type="compute",
                task_name=f"compute-{i}",
                callable=lambda x: x * 2,
                args=(i,),
                timeout=5.0,
            )
            scheduler.submit_task(t)
        time.sleep(3)
        completed = sum(
            1 for tid in [t.task_id for t in queue._tasks.values()]
            if queue.status_of(tid) == "completed"
        )
        assert completed == 4, f"Expected 4 completed, got {completed}"

    print("context manager exited cleanly")


def test_stats():
    """Scheduler stats are populated."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    for i in range(4):
        t = Task(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=lambda x: x * 2,
            args=(i,),
            timeout=5.0,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(3)

    stats = scheduler.stats()
    assert "tasks_submitted" in stats
    assert "tasks_completed" in stats
    assert "scheduler_state" in stats
    assert stats["tasks_completed"] == 4
    assert stats["scheduler_state"] == "running"

    scheduler.stop()
    pool.shutdown()


def test_max_concurrent():
    """Max concurrent tasks respected."""
    queue = TaskQueue(max_size=100, default_timeout=30.0)
    pool = WorkerPoolManager(max_workers=4)
    config = SchedulerConfig(max_concurrent_tasks=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool, config=config)

    def slow_task(x):
        time.sleep(2)
        return x

    for i in range(6):
        scheduler.submit(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=slow_task,
            args=(i,),
            timeout=10.0,
        )

    scheduler.start()
    time.sleep(1)
    running = scheduler.stats()["running_tasks"]
    assert running <= 2, f"Expected at most 2 running, got {running}"
    time.sleep(8)
    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 6, f"Expected 6 completed, got {completed}"

    scheduler.stop()
    pool.shutdown()


def test_convenience_submit():
    """Convenience submit() method works."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    tid = scheduler.submit(
        task_type="compute",
        task_name="convenience-test",
        callable=lambda x: x + 1,
        args=(41,),
        timeout=5.0,
    )

    scheduler.start()
    time.sleep(2)

    status = queue.status_of(tid)
    result = queue.result_of(tid)
    assert status == "completed", f"Expected completed, got {status}"
    assert result == 42, f"Expected 42, got {result}"

    scheduler.stop()
    pool.shutdown()


def test_create_factory():
    """Factory function creates scheduler."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    scheduler = create_task_scheduler(queue, pool)
    assert scheduler is not None
    scheduler.start()
    scheduler.stop()
    pool.shutdown()


def test_stress():
    """Stress test with 200 tasks."""
    queue = TaskQueue(max_size=500, default_timeout=30.0)
    pool = WorkerPoolManager(max_workers=8)
    scheduler = TaskScheduler(queue=queue, worker_pool=pool)

    for i in range(200):
        t = Task(
            task_type="compute",
            task_name=f"compute-{i}",
            callable=lambda x: x * 2,
            args=(i,),
            timeout=5.0,
        )
        scheduler.submit_task(t)

    scheduler.start()
    time.sleep(15)

    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 200, f"Expected 200 completed, got {completed}"

    scheduler.stop()
    pool.shutdown()
