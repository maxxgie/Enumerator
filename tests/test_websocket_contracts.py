"""WebSocket contract tests: auth gating + ping/pong + stats stream.

Both websocket surfaces must reject unauthenticated connections
(close code 4401) before accepting:
- gui_server ``/ws`` (cookie-session; frontend connects same-origin)
- platform API ``/ws/live`` (X-API-Key header or gui_token cookie)
"""
import os
import tempfile

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.conftest import make_database
from tests.test_route_contracts import _api_keys


@pytest.fixture(scope="module")
def gui_app():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    tmp = tempfile.mkdtemp()
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        fh.write(f"settings:\n  audit_log: {os.path.join(tmp, 'audit.jsonl')}\n")
    from scanner.gui_server import create_gui_app

    return create_gui_app(
        db_path=os.path.join(tmp, "gui.db"),
        config_path=cfg_path,
        dist_dir=os.path.join(tmp, "dist"),
    )


@pytest.fixture(scope="module")
def gui_admin(gui_app):
    admin = TestClient(gui_app, raise_server_exceptions=False)
    resp = admin.post("/api/gui/setup", json={
        "username": "ws-admin", "email": "ws@example.com",
        "password": "Str0ng!Passw0rd"})
    assert resp.status_code == 200, resp.text
    return admin


def test_gui_ws_requires_session_cookie(gui_app):
    anon = TestClient(gui_app, raise_server_exceptions=False)
    with pytest.raises(WebSocketDisconnect) as exc:
        with anon.websocket_connect("/ws") as ws:
            ws.receive_text()
    assert exc.value.code == 4401


def test_gui_ws_ping_pong_with_session(gui_admin):
    with gui_admin.websocket_connect("/ws") as ws:
        first = ws.receive_json()
        assert first["type"] == "connected"
        ws.send_json({"type": "ping"})
        assert ws.receive_json() == {"type": "pong"}


def test_platform_ws_live_requires_key_or_cookie():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from scanner.platform.api.api import create_app

    db = make_database(os.path.join(tempfile.mkdtemp(), "ws.db"))
    try:
        pid = db.create_program("p")
        db.add_scope_rule(pid, "allow", "domain", "example.com")
        auth, admin_key, _viewer_key = _api_keys(db)
        app = create_app(db, auth)

        anon = TestClient(app, raise_server_exceptions=False)
        with pytest.raises(WebSocketDisconnect) as exc:
            with anon.websocket_connect("/ws/live") as ws:
                ws.receive_json()
        assert exc.value.code == 4401

        keyed = TestClient(app, raise_server_exceptions=False,
                           headers={"X-API-Key": admin_key})
        with keyed.websocket_connect("/ws/live") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "stats"
            assert isinstance(msg["data"], dict)
    finally:
        db.close()
