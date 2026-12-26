"""End-to-end tests for the real GUI worker transition chain."""

from __future__ import annotations

import json
import os
import tempfile
import time

import pytest
from fastapi.testclient import TestClient


def _make_app(monkeypatch, handler=None):
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    if handler is not None:
        monkeypatch.setattr(
            "scanner.gui_server.gui_module_runner.build_handlers",
            lambda *a, **k: {"test.e2e_task": handler},
        )
    from scanner.gui_server import create_gui_app
    app = create_gui_app(db_path=os.path.join(tmp, "gui.db"),
                         config_path=cfg_path,
                         dist_dir=os.path.join(tmp, "dist"))
    return app, tmp


def test_gui_worker_startup_registers_alive(monkeypatch) -> None:
    app, tmp = _make_app(monkeypatch)
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/setup", json={
            "username": "e2e-admin", "email": "e2e@example.com",
            "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text
        workers = {w["worker_id"]: w for w in app.state.database.list_workers()}
        assert "gui-worker" in workers
        assert workers["gui-worker"]["alive"] is True
        health = client.get("/api/gui/health")
        assert health.status_code == 200
        assert "workers" in health.json()
        assert "tasks" in health.json()


def test_gui_worker_task_claim_heartbeat_completion(monkeypatch) -> None:
    def handler(payload):
        time.sleep(0.6)
        return {"ok": True, "value": payload.get("value")}

    app, tmp = _make_app(monkeypatch, handler)
    database = app.state.database
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/setup", json={
            "username": "e2e2-admin", "email": "e2e2@example.com",
            "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text
        task_id = database.enqueue_task("test.e2e_task", {"value": 42},
                                       queue="gui", max_attempts=1)
        # Wait for claim (running)
        deadline = time.monotonic() + 10.0
        task = None
        claimed = False
        while time.monotonic() < deadline:
            rows = database.list_tasks(50)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] == "running":
                claimed = True
                assert task["worker"] is not None
                break
            if task and task["status"] in ("done", "failed", "dead"):
                break
            time.sleep(0.1)
        assert claimed, f"Task not claimed: {task}"
        # Wait for completion
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            rows = database.list_tasks(50)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] in ("done", "failed", "dead"):
                break
            time.sleep(0.1)
        assert task is not None
        assert task["status"] == "done", task
        assert json.loads(task["result"])["value"] == 42
        # Queue visibility via health
        health = client.get("/api/gui/health")
        assert health.status_code == 200


def test_gui_worker_stale_timeout_reclaims(monkeypatch) -> None:
    def handler(payload):
        time.sleep(5.0)
        return {"ok": True}

    app, tmp = _make_app(monkeypatch, handler)
    database = app.state.database
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/setup", json={
            "username": "e2e3-admin", "email": "e2e3@example.com",
            "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text
        task_id = database.enqueue_task("test.e2e_task", {}, queue="gui",
                                       max_attempts=1)
        # Wait for running
        deadline = time.monotonic() + 10.0
        task = None
        while time.monotonic() < deadline:
            rows = database.list_tasks(50)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] == "running":
                break
            time.sleep(0.1)
        assert task is not None and task["status"] == "running"
        # Force stale by backdating heartbeat
        from scanner.core.db_models import Task
        with database.session() as s:
            t = s.get(Task, task_id)
            t.heartbeat_at = "2000-01-01T00:00:00+00:00"
            t.updated_at = "2000-01-01T00:00:00+00:00"
            s.commit()
        reclaimed = database.reclaim_stale_tasks(lease_seconds=1, queue="gui")
        assert reclaimed >= 1
        rows = database.list_tasks(50)
        task = next((r for r in rows if r["id"] == task_id), None)
        assert task["status"] in ("queued", "dead"), task