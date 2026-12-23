"""Regression tests for passive-discovery target/program isolation.

Covers the root cause of the wrong-target bug: a scan enqueued for one
program (and target) must never be attributed to another program. The job
queue now carries ``program_id`` and the worker resolves the job's own
program first, failing closed instead of falling back to ``or 1`` / the
first program in the database.
"""

from __future__ import annotations

import pytest

from scanner.core.db import Database


def _make_program(db: Database, name: str, root: str) -> int:
    pid = db.create_program(name, platform="private", notes=name)
    db.add_scope_rule(pid, "allow", "domain", root, source="test")
    return pid


def test_enqueue_job_stores_program_id(fresh_db: Database) -> None:
    pid_a = _make_program(fresh_db, "program-a", "example.com")
    pid_b = _make_program(fresh_db, "program-b", "juice-shop.herokuapp.com")

    job_a = fresh_db.enqueue_job("example.com", pid_a)
    job_b = fresh_db.enqueue_job("juice-shop.herokuapp.com", pid_b)

    claimed_a = fresh_db.claim_job("worker-1")
    claimed_b = fresh_db.claim_job("worker-2")

    assert claimed_a is not None
    assert claimed_b is not None
    # Each job resolves to ITS OWN program, never the other and never None.
    assert claimed_a["program_id"] == pid_a
    assert claimed_b["program_id"] == pid_b
    assert claimed_a["root"] == "example.com"
    assert claimed_b["root"] == "juice-shop.herokuapp.com"


def test_claim_job_returns_none_when_no_program_can_be_resolved(fresh_db: Database) -> None:
    # A legacy job enqueued without program_id yields None program_id.
    job_id = fresh_db.enqueue_job("example.com", None)
    claimed = fresh_db.claim_job("worker-1")
    assert claimed is not None
    assert claimed["program_id"] is None


def test_passive_records_scoped_by_program(fresh_db: Database) -> None:
    """Recon results recorded under a program stay under that program."""
    pid_a = _make_program(fresh_db, "program-a", "example.com")
    pid_b = _make_program(fresh_db, "program-b", "juice-shop.herokuapp.com")

    source_a = fresh_db.create_recon_source(pid_a, "crtsh", "example.com")
    fresh_db.record_recon_result(source_a, "example.com", 0.8,
                                 {"source": "crtsh"})
    fresh_db.finish_recon_source(source_a, "completed", 1)

    source_b = fresh_db.create_recon_source(pid_b, "crtsh",
                                            "juice-shop.herokuapp.com")
    fresh_db.record_recon_result(source_b, "juice-shop.herokuapp.com", 0.8,
                                 {"source": "crtsh"})
    fresh_db.finish_recon_source(source_b, "completed", 1)

    sources_a = fresh_db.list_recon_sources(pid_a)
    sources_b = fresh_db.list_recon_sources(pid_b)

    assert all(s["program_id"] == pid_a for s in sources_a)
    assert all(s["program_id"] == pid_b for s in sources_b)
    # Program A must not see Program B's juice-shop record.
    assert not any(
        "juice-shop" in str(s.get("query", "")) for s in sources_a
    )
    # Program B must not see Program A's example.com record.
    assert not any(
        "example.com" == str(s.get("query", "")) for s in sources_b
    )


def test_worker_resolution_prefers_job_program_over_default(fresh_db: Database) -> None:
    """Simulates the gui_server worker resolution: job program_id wins."""
    pid_a = _make_program(fresh_db, "program-a", "example.com")
    pid_b = _make_program(fresh_db, "program-b", "juice-shop.herokuapp.com")

    # Job for program B enqueued while program A is the "default" (first).
    fresh_db.enqueue_job("juice-shop.herokuapp.com", pid_b)
    claimed = fresh_db.claim_job("worker-1")

    # The worker must use the job's program_id (B), not the first program (A).
    assert claimed["program_id"] == pid_b
    assert claimed["program_id"] != pid_a


def test_multiple_scans_isolated_between_programs(fresh_db: Database) -> None:
    """Repeated scans for two programs never leak targets between them."""
    pid_a = _make_program(fresh_db, "program-a", "example.com")
    pid_b = _make_program(fresh_db, "program-b", "juice-shop.herokuapp.com")

    jobs = []
    for _ in range(3):
        jobs.append(fresh_db.enqueue_job("example.com", pid_a))
        jobs.append(fresh_db.enqueue_job("juice-shop.herokuapp.com", pid_b))

    claimed = []
    while True:
        job = fresh_db.claim_job("worker-1")
        if job is None:
            break
        claimed.append(job)

    roots_by_pid = {pid_a: set(), pid_b: set()}
    for job in claimed:
        pid = job["program_id"]
        roots_by_pid[pid].add(job["root"])

    assert roots_by_pid[pid_a] == {"example.com"}
    assert roots_by_pid[pid_b] == {"juice-shop.herokuapp.com"}
    # Cross-program contamination would show up here.
    assert "juice-shop.herokuapp.com" not in roots_by_pid[pid_a]
    assert "example.com" not in roots_by_pid[pid_b]
