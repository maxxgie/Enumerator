"""Test pool task lease renewal during simulated busy period."""

from __future__ import annotations

import os
import sys
import time
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient


def _make_app(monkeypatch, handler=None):
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile
    tmp = __import__("tempfile").mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    if handler is not None:
        monkeypatch.setattr(
            "scanner.gui_server.gui_module_runner.build_handlers",
            lambda *a, **k: {"test.pool_task": handler},
        )
    from scanner.gui_server import create_gui_app
    app = create_gui_app(db_path=os.path.join(tmp, "gui.db"),
                         config_path=cfg_path,
                         dist_dir=os.path.join(tmp, "dist"))
    return app, tmp


def test_pool_task_lease_renewal_background_thread_active() -> None:
    """Verify the background lease renewal thread is alive and renews pool-task leases."""
    import tempfile
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    from scanner.gui_server import create_gui_app

    called = {"count": 0}

    async def handler(payload):
        called["count"] += 1
        # Long enough for the background renewal loop to fire several times.
        await __import__("asyncio").sleep(2.5)
        return {"ok": True}

    with patch("scanner.gui_server.gui_module_runner.build_handlers",
               lambda *a, **k: {"test.pool_task": handler}):
        app = create_gui_app(db_path=os.path.join(tmp, "gui.db"),
                             config_path=cfg_path,
                             dist_dir=os.path.join(tmp, "dist"))

    database = app.state.database
    heartbeats = []

    def tracking_heartbeat(task_id, worker=None):
        heartbeats.append((int(task_id), worker))
        return database.heartbeat_task(task_id, worker)

    database.heartbeat_task = tracking_heartbeat

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/setup", json={
            "username": "bg-admin", "email": "bg@example.com",
            "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text

        task_id = database.enqueue_task("test.pool_task", {"value": 1},
                                       queue="gui", max_attempts=1)

        # Wait for claim.
        deadline = time.monotonic() + 10.0
        task = None
        while time.monotonic() < deadline:
            rows = database.list_tasks(50)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] == "running":
                break
            time.sleep(0.1)
        assert task is not None and task["status"] == "running"

        # Wait for completion.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            rows = database.list_tasks(50)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] in ("done", "failed", "dead"):
                break
            time.sleep(0.1)
        assert task is not None

        # Verify the background thread exists and renewed leases.
        assert hasattr(app.state, "lease_renew_thread"), \
            "Missing lease_renew_thread on app.state"
        assert app.state.lease_renew_thread.is_alive(), \
            "lease_renew_thread should be alive"

        # Verify lease heartbeats were received (initial + renewals).
        lease_hbs = [h for h in heartbeats if h[0] == task_id]
        assert len(lease_hbs) >= 2, \
            f"Expected >= 2 heartbeats for task {task_id}, got {len(lease_hbs)}: {lease_hbs}"

        print(f"Heartbeats received: {len(lease_hbs)}")
        print(f"Background thread alive: {app.state.lease_renew_thread.is_alive()}")
