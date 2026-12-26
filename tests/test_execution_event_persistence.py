"""Persisted buffered execution events and canonical replay tests."""

from __future__ import annotations

import asyncio
import os
import tempfile

from fastapi.testclient import TestClient

from scanner.core.db import Database
from scanner.platform.infra.buffered_scheduler import BufferedEventBuffer
from scanner.platform.infra.execution_bus import StreamChunk


def test_buffer_sink_receives_only_canonical_unique_events() -> None:
    persisted: list[StreamChunk] = []
    buf = BufferedEventBuffer(max_events_per_run=2,
                              event_sink=persisted.append)
    event = StreamChunk(run_id="r1", engine_id="eng", sequence=99,
                        data={"channel": "stdout", "line": "one"})
    first = buf.append(event)
    assert first is not None
    assert first.sequence == 0
    assert buf.append(event) is None  # duplicate dropped before sink
    second = buf.append(StreamChunk(
        run_id="r1", engine_id="eng", sequence=0,
        data={"channel": "stdout", "line": "two"}))
    third = buf.append(StreamChunk(
        run_id="r1", engine_id="eng", sequence=0,
        data={"channel": "stdout", "line": "three"}))
    assert second is not None and third is not None
    assert [e.sequence for e in persisted] == [0, 1, 2]
    assert [e.data["line"] for e in persisted] == ["one", "two", "three"]
    assert buf.count("r1") == 2  # bounded memory still applies


def test_database_execution_event_roundtrip_and_order() -> None:
    tmp = tempfile.mkdtemp()
    db = Database(os.path.join(tmp, "events.db"))
    try:
        assert db.save_execution_event({
            "run_id": "run-a", "engine_id": "eng", "sequence": 1,
            "timestamp": "2026-01-01T00:00:01+00:00", "kind": "stream",
            "data": {"line": "later"},
        }) is True
        assert db.save_execution_event({
            "run_id": "run-a", "engine_id": "eng", "sequence": 0,
            "timestamp": "2026-01-01T00:00:00+00:00", "kind": "status",
            "data": {"lifecycle": "started"},
        }) is True
        assert db.save_execution_event({
            "run_id": "run-a", "engine_id": "eng", "sequence": 0,
            "timestamp": "2026-01-01T00:00:00+00:00", "kind": "status",
            "data": {"lifecycle": "started"},
        }) is False
        events = db.list_execution_events("run-a")
        assert [e["sequence"] for e in events] == [0, 1]
        assert events[0]["data"]["lifecycle"] == "started"
        assert events[1]["data"]["line"] == "later"
        after = db.list_execution_events("run-a", since_sequence=0)
        assert [e["sequence"] for e in after] == [1]
        recent = db.list_recent_execution_events()
        assert [e["sequence"] for e in recent] == [0, 1]
    finally:
        db.close()


def test_gui_websocket_replays_persisted_events_after_restart() -> None:
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    db_path = os.path.join(tmp, "gui.db")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    from scanner.gui_server import create_gui_app
    from scanner.platform.infra.execution_bus import RunRequest

    app1 = create_gui_app(db_path=db_path, config_path=cfg_path,
                          dist_dir=os.path.join(tmp, "dist"))
    with TestClient(app1, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/setup", json={
            "username": "persist-admin", "email": "persist@example.com",
            "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text
        sched = app1.state.execution_scheduler

        async def engine(deps) -> None:
            deps.event_bus.publish(StreamChunk(
                run_id=deps.run_id, engine_id="eng", sequence=42,
                data={"channel": "stdout", "line": "persist me"}))

        sched.register("persist.eng", engine)
        state = asyncio.run(sched.run(RunRequest(
            engine_id="persist.eng", targets=["a"], run_id="persist-run")))
        assert state.status == "completed"
        stored = app1.state.database.list_execution_events("persist-run")
        assert [e["sequence"] for e in stored] == [0, 1, 2]
        assert stored[1]["data"]["line"] == "persist me"

    # Restart with the same database and log in again.
    app2 = create_gui_app(db_path=db_path, config_path=cfg_path,
                          dist_dir=os.path.join(tmp, "dist"))
    with TestClient(app2, raise_server_exceptions=False) as client:
        resp = client.post("/api/gui/login", json={
            "username": "persist-admin", "password": "Str0ng!Passw0rd"})
        assert resp.status_code == 200, resp.text
        api = client.get("/api/gui/execution/events",
                         params={"run_id": "persist-run"})
        assert api.status_code == 200
        events = api.json()["events"]
        assert [e["sequence"] for e in events] == [0, 1, 2]
        assert events[0]["data"]["lifecycle"] == "started"
        assert events[2]["data"]["lifecycle"] == "completed"

        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "connected"
            replayed = [ws.receive_json() for _ in range(3)]
        assert all(m["type"] == "execution_event" for m in replayed)
        assert all(m["data"]["run_id"] == "persist-run" for m in replayed)
        assert [m["data"]["sequence"] for m in replayed] == [0, 1, 2]
        kinds = [m["data"]["kind"] for m in replayed]
        assert kinds == ["status", "stream", "status"]
        # The interrupted run from app1 was finalized at app2 startup.
        assert replayed[2]["data"]["data"]["final"] is True


def test_crash_recovery_finalizes_open_persisted_execution_run() -> None:
    from scanner.platform.infra.crash_recovery import recover_interrupted_runs

    tmp = tempfile.mkdtemp()
    db = Database(os.path.join(tmp, "crash.db"))
    try:
        db.save_execution_event({
            "run_id": "open-run", "engine_id": "eng", "sequence": 0,
            "kind": "status", "data": {"lifecycle": "started"},
        })
        db.save_execution_event({
            "run_id": "open-run", "engine_id": "eng", "sequence": 1,
            "kind": "stream", "data": {"line": "partial"},
        })
        out = recover_interrupted_runs(db)
        assert out["counts"]["execution_event_runs"] == 1
        events = db.list_execution_events("open-run")
        assert [e["sequence"] for e in events] == [0, 1, 2]
        final = events[-1]
        assert final["kind"] == "status"
        assert final["data"]["final"] is True
        assert final["data"]["interrupted"] is True
        assert final["data"]["error"] == "interrupted by process exit"
        # Recovery is idempotent: final runs are left alone.
        out2 = recover_interrupted_runs(db)
        assert out2["counts"]["execution_event_runs"] == 0
        assert len(db.list_execution_events("open-run")) == 3
    finally:
        db.close()
