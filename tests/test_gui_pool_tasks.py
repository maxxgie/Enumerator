"""GUI module tasks run through pool workers with real per-worker leases."""

from __future__ import annotations

import json
import os
import tempfile
import time

from fastapi.testclient import TestClient


def test_gui_task_runs_on_pool_worker_with_lease_heartbeat(monkeypatch) -> None:
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")

    def handler(payload: dict) -> dict:
        # Stay alive long enough for the lease renewal loop to run.
        time.sleep(1.4)
        return {"ok": True, "value": payload.get("value")}

    monkeypatch.setattr(
        "scanner.gui_server.gui_module_runner.build_handlers",
        lambda *args, **kwargs: {"test.pool_task": handler},
    )

    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    database = app.state.database
    original_heartbeat = database.heartbeat_task
    heartbeats: list[tuple[int, str | None]] = []

    def tracking_heartbeat(task_id: int, worker: str | None = None) -> bool:
        heartbeats.append((int(task_id), worker))
        return original_heartbeat(task_id, worker)

    database.heartbeat_task = tracking_heartbeat

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post(
            "/api/gui/setup",
            json={
                "username": "pool-admin",
                "email": "pool@example.com",
                "password": "Str0ng!Passw0rd",
            },
        )
        assert resp.status_code == 200, resp.text
        task_id = database.enqueue_task(
            "test.pool_task", {"value": 7}, queue="gui", max_attempts=1)
        deadline = time.monotonic() + 8.0
        task = None
        while time.monotonic() < deadline:
            rows = database.list_tasks(20)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] in ("done", "failed", "dead"):
                break
            time.sleep(0.1)
        assert task is not None
        assert task["status"] == "done", task
        assert json.loads(task["result"])["value"] == 7
        pool_workers = app.state.worker_pool.list_workers()
        assert task["worker"] in pool_workers
        assert task["worker"] != "gui-worker"
        lease_heartbeats = [
            (tid, worker) for tid, worker in heartbeats
            if tid == task_id and worker == task["worker"]
        ]
        # Initial lease heartbeat plus at least one renewal while running.
        assert len(lease_heartbeats) >= 2
        stats = app.state.worker_pool.worker_stats()
        assert sum(int(w.get("tasks_completed", 0)) for w in stats) >= 1


def test_current_worker_id_is_set_inside_pool_callable() -> None:
    from scanner.platform.infra.managed_worker_pool import (
        WorkerPoolManager,
        current_worker_id,
    )

    pool = WorkerPoolManager(max_workers=1)
    try:
        seen: list[str | None] = []
        task_id = pool.submit(lambda: seen.append(current_worker_id()))
        assert pool.wait(task_id, timeout=3.0)
        assert seen == ["generic-1"]
        assert current_worker_id() is None
    finally:
        pool.shutdown(wait=True)


def test_gui_task_lease_renewed_during_long_run(monkeypatch) -> None:
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")

    def handler(payload: dict) -> dict:
        time.sleep(2.0)
        return {"ok": True, "value": payload.get("value")}

    monkeypatch.setattr(
        "scanner.gui_server.gui_module_runner.build_handlers",
        lambda *args, **kwargs: {"test.pool_task": handler},
    )

    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    database = app.state.database
    original_heartbeat = database.heartbeat_task
    heartbeats = []

    def tracking_heartbeat(task_id, worker=None):
        heartbeats.append((int(task_id), worker))
        return original_heartbeat(task_id, worker)

    database.heartbeat_task = tracking_heartbeat

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post(
            "/api/gui/setup",
            json={
                "username": "lease-admin",
                "email": "lease@example.com",
                "password": "Str0ng!Passw0rd",
            },
        )
        assert resp.status_code == 200, resp.text
        task_id = database.enqueue_task(
            "test.pool_task", {"value": 9}, queue="gui", max_attempts=1)
        deadline = time.monotonic() + 10.0
        task = None
        pressured = False
        while time.monotonic() < deadline:
            rows = database.list_tasks(20)
            task = next((r for r in rows if r["id"] == task_id), None)
            if task and task["status"] == "running" and not pressured:
                reclaimed = database.reclaim_stale_tasks(
                    lease_seconds=1, queue="gui")
                assert reclaimed == 0, (reclaimed, task)
                pressured = True
            if task and task["status"] in ("done", "failed", "dead"):
                break
            time.sleep(0.1)
        assert task is not None
        assert task["status"] == "done", task
        lease_heartbeats = [
            (tid, worker) for tid, worker in heartbeats
            if tid == task_id and worker == task["worker"]
        ]
        assert len(lease_heartbeats) >= 3
