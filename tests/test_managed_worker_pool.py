"""Tests for the Managed Worker Pool component."""

from __future__ import annotations

import time

from scanner.platform.infra.managed_worker_pool import (
    WorkerPoolManager,
    WorkerState,
    register_worker_type,
    list_worker_types,
)


def test_basic_execution():
    pool = WorkerPoolManager(max_workers=2)
    try:
        tid = pool.submit(lambda x: x + 1, 5)
        assert pool.wait(tid, timeout=5)
        assert pool.task_result(tid) == 6
        assert pool.task_status(tid) == "completed"
    finally:
        pool.shutdown()


def test_concurrent_execution():
    pool = WorkerPoolManager(max_workers=4)
    try:
        starts = []

        def task(x):
            starts.append(time.monotonic())
            time.sleep(0.3)
            return x

        ids = [pool.submit(task, i) for i in range(4)]
        pool.wait_all(timeout=5)
        spread = max(starts) - min(starts)
        assert spread < 0.15, f"tasks not concurrent: spread={spread}"
        assert all(pool.task_status(tid) == "completed" for tid in ids)
    finally:
        pool.shutdown()


def test_worker_reuse():
    pool = WorkerPoolManager(max_workers=2)
    try:
        ids = [pool.submit(lambda x: x, i) for i in range(6)]
        pool.wait_all(timeout=10)
        stats = pool.worker_stats()
        total = sum(w["tasks_completed"] for w in stats)
        assert total == 6
        # at least one worker handled multiple tasks
        assert any(w["tasks_completed"] > 1 for w in stats)
    finally:
        pool.shutdown()


def test_failure_isolation():
    pool = WorkerPoolManager(max_workers=2)
    try:
        def fail_task(x):
            if x == 1:
                raise ValueError("boom")
            return x

        ids = [pool.submit(fail_task, i) for i in range(4)]
        pool.wait_all(timeout=10)
        statuses = [pool.task_status(tid) for tid in ids]
        assert statuses[1] == "failed"
        assert pool.task_error(ids[1]) is not None
        # other tasks completed
        assert statuses[0] == "completed"
        assert statuses[2] == "completed"
        assert statuses[3] == "completed"
        # workers still idle/usable
        assert all(w["state"] == "idle" for w in pool.worker_states())
    finally:
        pool.shutdown()


def test_graceful_shutdown():
    pool = WorkerPoolManager(max_workers=2)
    for i in range(4):
        pool.submit(lambda x: (time.sleep(0.05), x)[1], i)
    pool.shutdown(wait=True)
    # all workers stopped
    assert all(not w.is_alive() for w in pool._workers)


def test_cancellation():
    pool = WorkerPoolManager(max_workers=1)
    try:
        def slow(x):
            time.sleep(5)
            return x

        tid = pool.submit(slow, 1)
        time.sleep(0.2)
        assert pool.cancel(tid)
        pool.wait(tid, timeout=2)
        assert pool.task_status(tid) == "cancelled"
    finally:
        pool.shutdown()


def test_timeout():
    pool = WorkerPoolManager(max_workers=1)
    try:
        def slow(x):
            time.sleep(5)
            return x

        tid = pool.submit(slow, 1, timeout=0.2)
        pool.wait(tid, timeout=2)
        assert pool.task_status(tid) == "timed_out"
    finally:
        pool.shutdown()


def test_no_deadlock_stress():
    pool = WorkerPoolManager(max_workers=8)
    try:
        ids = [pool.submit(lambda x: x * 2, i) for i in range(100)]
        assert pool.wait_all(timeout=30)
        stats = pool.pool_stats()
        assert stats["completed"] == 100
        assert stats["failed"] == 0
    finally:
        pool.shutdown()


def test_worker_type_registration():
    register_worker_type("custom_pool_type", description="test")
    assert "custom_pool_type" in list_worker_types()


def test_context_manager():
    with WorkerPoolManager(max_workers=2) as pool:
        tid = pool.submit(lambda x: x + 1, 5)
        pool.wait(tid, timeout=5)
        assert pool.task_result(tid) == 6


def test_pool_stats():
    pool = WorkerPoolManager(max_workers=3)
    try:
        ids = [pool.submit(lambda x: x, i) for i in range(3)]
        pool.wait_all(timeout=5)
        stats = pool.pool_stats()
        assert stats["total_workers"] == 3
        assert stats["completed"] == 3
        assert stats["total_tasks"] == 3
    finally:
        pool.shutdown()


def test_worker_stats_fields():
    pool = WorkerPoolManager(max_workers=1)
    try:
        tid = pool.submit(lambda x: x, 1)
        pool.wait(tid, timeout=5)
        ws = pool.worker_stats()
        assert len(ws) == 1
        w = ws[0]
        assert "worker_id" in w
        assert "worker_type" in w
        assert "tasks_completed" in w
        assert "tasks_failed" in w
        assert "total_runtime" in w
        assert "average_execution_time" in w
        assert "status" in w
        assert w["tasks_completed"] == 1
    finally:
        pool.shutdown()


def test_resize():
    pool = WorkerPoolManager(max_workers=2)
    try:
        assert pool.pool_stats()["total_workers"] == 2
        pool.resize(4)
        assert pool.pool_stats()["total_workers"] == 4
        pool.resize(1)
        assert pool.pool_stats()["total_workers"] == 1
    finally:
        pool.shutdown()
