"""GUI execution bus bridge tests: buffered scheduler events over WebSocket."""

from __future__ import annotations

import asyncio
import os
import tempfile

from fastapi.testclient import TestClient

from scanner.gui.execution_bridge import (
    EXECUTION_EVENT_MESSAGE_TYPE,
    ExecutionBusWebSocketBridge,
    execution_event_to_message,
)
from scanner.platform.infra.buffered_scheduler import create_buffered_scheduler
from scanner.platform.infra.execution_bus import (
    RunRequest,
    SchedulerDependencies,
    StreamChunk,
    create_event_bus,
)


def test_execution_event_to_message_is_json_safe() -> None:
    bus = create_event_bus()
    event = StreamChunk(
        run_id="r1",
        engine_id="testssl",
        sequence=2,
        data={"channel": "stdout", "line": "hello", "extra": {1, 2}},
    )
    bus.publish(event)
    msg = execution_event_to_message(event)
    assert msg["type"] == EXECUTION_EVENT_MESSAGE_TYPE
    data = msg["data"]
    assert data["run_id"] == "r1"
    assert data["engine_id"] == "testssl"
    assert data["sequence"] == 2
    assert data["kind"] == "stream"
    assert data["data"]["line"] == "hello"
    assert sorted(data["data"]["extra"]) == [1, 2]
    assert isinstance(data["timestamp"], str)


def test_buffered_scheduler_events_are_forwarded_in_order() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        received: list[dict] = []
        done = asyncio.Event()

        async def broadcast(message: dict) -> None:
            received.append(message)
            if len(received) >= 3:
                done.set()

        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        bridge = ExecutionBusWebSocketBridge(
            bus, broadcast, buffer=sched.buffer)
        bridge.start()

        async def engine(deps) -> None:
            deps.event_bus.publish(
                StreamChunk(
                    run_id=deps.run_id,
                    engine_id="eng",
                    sequence=0,
                    data={"channel": "stdout", "line": "live line"},
                )
            )

        sched.register("eng", engine)
        await sched.run(
            RunRequest(engine_id="eng", targets=["a"], run_id="gui-run")
        )
        await asyncio.wait_for(done.wait(), timeout=2.0)
        assert len(received) == 3
        assert all(m["type"] == EXECUTION_EVENT_MESSAGE_TYPE for m in received)
        assert all(m["data"]["run_id"] == "gui-run" for m in received)
        sequences = [m["data"]["sequence"] for m in received]
        assert sequences == [0, 1, 2]
        assert received[0]["data"]["kind"] == "status"
        assert received[0]["data"]["data"]["lifecycle"] == "started"
        assert received[1]["data"]["kind"] == "stream"
        assert received[1]["data"]["data"]["line"] == "live line"
        assert received[1]["data"]["data"]["channel"] == "stdout"
        assert received[2]["data"]["kind"] == "status"
        assert received[2]["data"]["data"]["lifecycle"] == "completed"
        bridge.stop()
        await sched.stop()

    asyncio.run(_run())


def test_gui_websocket_receives_buffered_scheduler_events() -> None:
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
                "username": "ws-exec-admin",
                "email": "ws-exec@example.com",
                "password": "Str0ng!Passw0rd",
            },
        )
        assert resp.status_code == 200, resp.text
        bus = app.state.execution_bus
        assert app.state.execution_bridge.running is True

        with client.websocket_connect("/ws") as ws:
            assert ws.receive_json()["type"] == "connected"
            sched = create_buffered_scheduler(
                SchedulerDependencies(event_bus=bus)
            )

            async def engine(deps) -> None:
                deps.event_bus.publish(
                    StreamChunk(
                        run_id=deps.run_id,
                        engine_id="eng",
                        sequence=0,
                        data={"channel": "stdout", "line": "hello gui"},
                    )
                )

            sched.register("eng", engine)
            asyncio.run(
                sched.run(
                    RunRequest(
                        engine_id="eng", targets=["a"], run_id="ws-run"
                    )
                )
            )
            asyncio.run(sched.stop())

            messages = [ws.receive_json() for _ in range(3)]
            assert all(
                m["type"] == EXECUTION_EVENT_MESSAGE_TYPE for m in messages
            )
            assert all(m["data"]["run_id"] == "ws-run" for m in messages)
            kinds = [m["data"]["kind"] for m in messages]
            assert kinds == ["status", "stream", "status"]
            assert [m["data"]["sequence"] for m in messages] == [0, 1, 2]
            assert messages[1]["data"]["data"]["line"] == "hello gui"
            assert messages[2]["data"]["data"]["lifecycle"] == "completed"
