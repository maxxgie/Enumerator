"""Tests for report scheduler wiring (hardening #12)."""

from __future__ import annotations

import tempfile

from scanner.core.db import Database
from scanner.platform.infra.scheduler import default_next_run, run_due


def _db() -> Database:
    return Database(tempfile.mkdtemp() + "/s.db")


def test_due_schedule_runs_once_and_disables() -> None:
    db = _db()
    db.add_schedule("nightly", "", "report", {"program_id": 1}, next_run=None)
    due = db.due_schedules()
    assert any(d["name"] == "nightly" for d in due)
    calls = []
    out = run_due(db, lambda t, p: calls.append((t, p)) or {"ok": True})
    assert out and out[0]["status"] == "ok"
    assert calls == [("report", {"program_id": 1})]
    # one-shot: disabled after run, no longer due
    assert db.get_schedule("nightly")["enabled"] is False
    assert db.due_schedules() == []
    db.close()


def test_recurring_schedule_keeps_enabled() -> None:
    db = _db()
    db.add_schedule("hourly", "every 1 h", "report", {}, next_run=None)
    out = run_due(db, lambda t, p: {"ok": True})
    assert out[0]["next_run"] is not None
    sch = db.get_schedule("hourly")
    assert sch["enabled"] is True
    assert sch["next_run"] is not None
    db.close()


def test_default_next_run_supports_every_and_cron() -> None:
    from datetime import UTC, datetime
    after = datetime(2026, 1, 1, tzinfo=UTC)
    assert default_next_run("every 5 m", after) is not None
    nxt = default_next_run("0 3 * * *", after)
    assert nxt is not None
    assert (nxt.hour, nxt.minute) == (3, 0)
    assert default_next_run("not a cron", after) is None


def test_cli_registration() -> None:
    from scanner.main import cli
    assert "schedule" in cli.commands
    assert "run-due" in cli.commands["report"].commands