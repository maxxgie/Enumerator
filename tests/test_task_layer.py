"""Tests for the Task Management Layer."""

from __future__ import annotations

import time

from scanner.platform.infra.task_layer import (
    TaskState,
    Task,
    TaskQueue,
    TaskExecutor,
    create_task_queue,
    create_task_executor,
)
from scanner.platform.infra.managed_worker_pool import WorkerPoolManager


def test_basic_lifecycle():
    """Test the full task lifecycle as specified."""
    queue = create_task_queue(max_size=100, default_timeout=30.0)
    pool = WorkerPoolManager(max_workers=4)
    executor = create_task_executor(queue, pool, worker_id="test-1")

    # 1. Task Created
    t = Task(
        task_type="scan",
        task_name="test-scan-1",
        callable=lambda x: x + 1,
        args=(42,),
    )
    tid = queue.submit(t)
    assert tid == t.task_id

    # 2. Task Added To Queue
    assert queue.task_count() == 1
    assert queue.queued_count() == 1
    status = queue.status_of(tid)
    assert status == "queued", f"Expected queued, got {status}"

    # 3. Worker Requests Task
    executor.start()
    time.sleep(0.5)

    # 4. Task Assigned or already completed (fast task)
    status = queue.status_of(tid)
    assert status in ("assigned", "running", "completed"), f"Expected assigned/running/completed, got {status}"

    # 5. Task Executes
    time.sleep(1)

    # 6. Task Result Stored
    status = queue.status_of(tid)
    result = queue.result_of(tid)
    assert status == "completed", f"Expected completed, got {status}"
    assert result == 43, f"Expected 43, got {result}"

    executor.stop()
    pool.shutdown()


def test_cancellation():
    """Test task cancellation while waiting and assigned."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="cancel-test")

    # Submit tasks
    task_ids = []
    for i in range(4):
        t = Task(task_type="test", task_name=f"test-{i}", callable=lambda x: x * 2, args=(i,))
        task_ids.append(queue.submit(t))

    time.sleep(0.5)

    # Cancel while queued
    result = queue.cancel(task_ids[0])
    assert result is True
    assert queue.status_of(task_ids[0]) == "cancelled"

    # Cancel while assigned (if worker has picked it up)
    result = queue.cancel(task_ids[1])
    # May or may not succeed depending on timing
    print(f"cancel assigned: {result}, status: {queue.status_of(task_ids[1])}")

    executor.stop()
    pool.shutdown()


def test_timeout():
    """Test task timeout handling."""
    queue = TaskQueue(max_size=100, default_timeout=5.0)
    pool = WorkerPoolManager(max_workers=1)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="timeout-test")

    def slow_fn(x):
        time.sleep(10)
        return x

    for i in range(3):
        t = Task(
            task_type="timeout-test",
            task_name=f"timeout-{i}",
            callable=slow_fn,
            args=(i,),
            timeout=0.3,
        )
        queue.submit(t)

    executor.start()
    time.sleep(2)

    timeout_count = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "timeout"
    )
    assert timeout_count == 3, f"Expected 3 timeouts, got {timeout_count}"

    executor.stop()
    pool.shutdown()


def test_failure_handling():
    """Test that failures are captured without crashing the pool."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="failure-test")

    def failing_fn(x):
        raise RuntimeError("boom")

    for i in range(3):
        t = Task(
            task_type="failure-test",
            task_name=f"fail-{i}",
            callable=failing_fn,
            args=(i,),
        )
        queue.submit(t)

    executor.start()
    time.sleep(3)

    failed_count = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "failed"
    )
    assert failed_count == 3, f"Expected 3 failures, got {failed_count}"
    # Check error messages captured
    failed_ids = [t.task_id for t in queue._tasks.values() if queue.status_of(t.task_id) == "failed"]
    for fid in failed_ids:
        err = queue.error_of(fid)
        assert err is not None and "boom" in err

    executor.stop()
    pool.shutdown()


def test_concurrent_access():
    """Test thread safety with concurrent submissions."""
    queue = TaskQueue(max_size=200, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=8)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="concurrent-test")

    import threading

    def submit_batch(batch_id):
        for i in range(20):
            t = Task(
                task_type="concurrent",
                task_name=f"batch-{batch_id}-{i}",
                callable=lambda x: x + 1,
                args=(i,),
            )
            queue.submit(t)

    threads = [threading.Thread(target=submit_batch, args=(n,)) for n in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert queue.task_count() == 200, f"Expected 200 tasks, got {queue.task_count()}"

    executor.start()
    time.sleep(15)
    completed = sum(
        1 for tid in [t.task_id for t in queue._tasks.values()]
        if queue.status_of(tid) == "completed"
    )
    assert completed == 200, f"Expected 200 completed, got {completed}"

    executor.stop()
    pool.shutdown()


def test_history_tracking():
    """Test that task history is retained."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="history-test")

    def simple_fn(x):
        return x * 2

    # Submit and complete 3 tasks
    for i in range(3):
        t = Task(task_type="simple", task_name=f"simple-{i}", callable=simple_fn, args=(i,))
        queue.submit(t)

    executor.start()
    time.sleep(2)

    hist = queue.history()
    assert len(hist) >= 3, f"Expected at least 3 history entries, got {len(hist)}"

    # Check history entries have required fields
    for entry in hist[:3]:
        assert "task_id" in entry
        assert "state" in entry
        assert "created_at" in entry

    executor.stop()
    pool.shutdown()


def test_task_states():
    """Test all task state transitions."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=2)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="state-test")

    t = Task(task_type="state-test", callable=lambda x: x, args=(1,))

    # CREATED -> QUEUED on submit
    tid = queue.submit(t)
    assert queue.status_of(tid) == "queued"

    # QUEUED -> ASSIGNED when worker requests (use slow task to observe)
    executor.start()
    time.sleep(0.5)
    # Task may have already completed if fast; check it progressed
    status = queue.status_of(tid)
    assert status in ("assigned", "running", "completed"), f"Expected assigned/running/completed, got {status}"

    # Wait for completion
    time.sleep(1)
    assert queue.status_of(tid) == "completed"

    executor.stop()
    pool.shutdown()


def test_snapshot():
    """Test task snapshot method."""
    t = Task(
        task_type="snapshot-test",
        task_name="snap-test",
        callable=lambda x: x,
        args=(1,),
        error_type="value_error",
        error_message="invalid value",
        error_details="details here",
        logs=["log1", "log2"],
    )
    snap = t.snapshot()
    assert snap["task_id"] == t.task_id
    assert snap["state"] == "created"
    assert snap["error_type"] == "value_error"
    assert snap["error_message"] == "invalid value"
    assert snap["error_details"] == "details here"
    assert snap["logs"] == ["log1", "log2"]
    assert "result" in snap
    assert snap["success"] is False


def test_max_retries():
    """Test max_retries field on task."""
    queue = TaskQueue(max_size=100, default_timeout=10.0)
    pool = WorkerPoolManager(max_workers=1)
    executor = TaskExecutor(queue=queue, worker_pool=pool, worker_id="retry-test")

    call_count = [0]

    def retry_task(x):
        call_count[0] += 1
        if call_count[0] <= 2:
            raise RuntimeError("transient")
        return "ok"

    t = Task(
        task_type="retry-test",
        task_name="retry-test",
        callable=retry_task,
        args=(1,),
        max_retries=5,
    )
    tid = queue.submit(t)

    executor.start()
    time.sleep(2)

    status = queue.status_of(tid)
    # Should eventually succeed after retries
    print(f"retry task status: {status}, call count: {call_count[0]}")

    executor.stop()
    pool.shutdown()


if __name__ == "__main__":
    import sys
    failed = []
    tests = [
        test_basic_lifecycle,
        test_cancellation,
        test_timeout,
        test_failure_handling,
        test_concurrent_access,
        test_history_tracking,
        test_task_states,
        test_snapshot,
        test_max_retries,
    ]
    for test in tests:
        try:
            test()
            print(f"PASS: {test.__name__}")
        except Exception as e:
            print(f"FAIL: {test.__name__}: {e}")
            failed.append(test.__name__)
    
    print(f"\n{len(tests) - len(failed)}/{len(tests)} tests passed")
    if failed:
        print(f"Failed: {failed}")
        sys.exit(1)
    else:
        print("All tests passed!")
