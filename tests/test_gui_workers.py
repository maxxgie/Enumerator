"""Worker registration and heartbeat tests for the GUI server."""

from __future__ import annotations

import os
import tempfile

from fastapi.testclient import TestClient

from scanner.platform.infra.managed_worker_pool import WorkerPoolManager


def test_worker_pool_pre_spawns_workers() -> None:
    pool = WorkerPoolManager(max_workers=3)
    try:
        workers = pool.list_workers()
        assert len(workers) == 3
        assert all(w.startswith("generic-") for w in workers)
    finally:
        pool.shutdown(wait=True)


def test_gui_startup_registers_alive_workers() -> None:
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.post(
            "/api/gui/setup",
            json={
                "username": "workers-admin",
                "email": "workers@example.com",
                "password": "Str0ng!Passw0rd",
            },
        )
        assert resp.status_code == 200, resp.text
        workers = {w["worker_id"]: w for w in app.state.database.list_workers()}
        assert "gui-worker" in workers
        assert workers["gui-worker"]["alive"] is True
        assert workers["gui-worker"]["worker_type"] == "gui"
        assert "worker-pool" in workers
        assert workers["worker-pool"]["alive"] is True
        pool_ids = [
            wid for wid in workers
            if wid.startswith("generic-")
        ]
        assert len(pool_ids) == 8
        assert all(workers[wid]["alive"] is True for wid in pool_ids)
        health = client.get("/api/gui/queue")
        assert health.status_code == 200
        ws = {w["worker_id"]: w for w in health.json()["workers"]}
        assert ws["gui-worker"]["alive"] is True
