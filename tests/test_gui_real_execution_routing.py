"""Real GUI module and scan runs go through the app BufferedScheduler."""

from __future__ import annotations

import asyncio
import os
import tempfile

from fastapi.testclient import TestClient

from scanner.engine_ecosystem import recon_pipeline as rpm
from scanner.gui import module_runner
from scanner.platform.infra.execution_bus import RunRequest


def _make_app():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(
            "settings:\n"
            f"  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n"
            f"  report_dir: {os.path.join(tmp, 'reports')}\n"
        )
    from scanner.gui_server import create_gui_app

    app = create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )
    return app, tmp


def _setup(client: TestClient, username: str) -> None:
    resp = client.post(
        "/api/gui/setup",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "Str0ng!Passw0rd",
        },
    )
    assert resp.status_code == 200, resp.text


def _receive_execution_events(ws, limit: int = 30) -> list[dict]:
    events = []
    for _ in range(limit):
        msg = ws.receive_json()
        if msg.get("type") != "execution_event":
            continue
        data = msg["data"]
        events.append(data)
        if (
            data.get("kind") == "status"
            and data.get("data", {}).get("lifecycle") == "completed"
        ):
            break
    return events


def test_app_creates_buffered_scheduler_on_execution_bus() -> None:
    app, _tmp = _make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        _setup(client, "exec-wire-admin")
        scheduler = app.state.execution_scheduler
        assert scheduler is not None
        assert scheduler.bus is app.state.execution_bus
        assert scheduler.has_handler("reports")
        assert scheduler.has_handler("recon")
        assert scheduler.has_handler("gui.scan")
        assert scheduler.has_handler("gui.workflow")


def test_real_module_run_emits_events_through_app_scheduler() -> None:
    app, _tmp = _make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        _setup(client, "exec-module-admin")
        db = app.state.database
        pid = db.create_program("module-program")
        scheduler = app.state.execution_scheduler
        handlers = module_runner.build_handlers(
            db,
            app.state.cfg_getter,
            app.state.queue_state,
            None,
            scheduler=scheduler,
        )
        handler = handlers["gui.module.reports"]
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "connected"
            result = handler({"program_id": pid, "root": "example.com"})
            assert isinstance(result, dict)
            assert "report" in result
            events = _receive_execution_events(ws)

        assert any(e["engine_id"] == "reports" for e in events)
        assert events[0]["data"].get("lifecycle") == "started"
        assert events[-1]["data"].get("lifecycle") == "completed"
        statuses = [e["data"].get("status") for e in events if e["kind"] == "status"]
        assert "running" in statuses
        assert "completed" in statuses
        lines = [
            e["data"].get("line")
            for e in events
            if e["kind"] == "stream" and e["data"].get("channel") == "stdout"
        ]
        assert any("reports: completed" in str(line) for line in lines)


def test_real_scan_handler_routes_through_app_scheduler_and_bus(
    monkeypatch,
) -> None:
    async def fake_run(self, roots, mode="passive"):
        return rpm.ReconPipelineResult(
            roots=roots,
            mode=mode,
            total=2,
            engines=[
                rpm.EngineRunSummary(
                    engine_id="subfinder", status="completed", count=2
                )
            ],
        )

    monkeypatch.setattr(rpm.ReconPipeline, "run", fake_run)

    app, _tmp = _make_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        _setup(client, "exec-scan-admin")
        db = app.state.database
        pid = db.create_program("scan-program")
        scheduler = app.state.execution_scheduler
        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "connected"
            state = asyncio.run(
                scheduler.run(
                    RunRequest(
                        engine_id="gui.scan",
                        targets=["example.com"],
                        run_id="scan-real-1",
                        program_id=pid,
                        metadata={
                            "job_id": 7,
                            "root": "example.com",
                            "program_id": pid,
                            "pipeline_cfg": {"settings": {}},
                        },
                    )
                )
            )
            assert state.status == "completed"
            assert state.result["total"] == 2
            assert state.result["engines"][0]["engine_id"] == "subfinder"
            events = _receive_execution_events(ws)

        assert any(e["engine_id"] == "gui.scan" for e in events)
        assert events[0]["data"].get("lifecycle") == "started"
        assert events[-1]["data"].get("lifecycle") == "completed"
        lines = [
            e["data"].get("line")
            for e in events
            if e["kind"] == "stream" and e["data"].get("channel") == "stdout"
        ]
        assert any("subfinder: completed (2)" in str(line) for line in lines)
