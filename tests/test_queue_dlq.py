"""Tests for queue DLQ + priority/cancellation persistence (hardening #11)."""

from __future__ import annotations

import tempfile

from scanner.core.db import Database


def _db() -> Database:
    return Database(tempfile.mkdtemp() + "/q.db")


def test_priority_persisted_and_claimed_first() -> None:
    db = _db()
    low = db.enqueue_task("scan", {"host": "low"}, priority=1)
    high = db.enqueue_task("scan", {"host": "high"}, priority=9)
    first = db.claim_task("w1")
    assert first["id"] == high
    second = db.claim_task("w1")
    assert second["id"] == low
    db.close()


def test_dead_letter_and_requeue() -> None:
    db = _db()
    tid = db.enqueue_task("scan", {"host": "h"}, max_attempts=1)
    db.claim_task("w1")
    db.fail_task(tid, "boom", retry=True)
    assert db.task_status(tid)["status"] == "dead"
    dead = db.list_dead_tasks()
    assert any(d["id"] == tid for d in dead)
    assert db.requeue_task(tid) is True
    assert db.task_status(tid)["status"] == "queued"
    db.close()


def test_cancel_persisted_and_skipped() -> None:
    db = _db()
    tid = db.enqueue_task("scan", {"host": "h"})
    assert db.cancel_task(tid, "operator") is True
    assert db.task_status(tid)["status"] == "cancelled"
    # cancelled tasks are never claimed
    assert db.claim_task("w1") is None
    # cancelling a terminal task is a no-op
    assert db.cancel_task(tid) is False
    db.close()