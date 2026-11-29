from fastapi.testclient import TestClient

from scanner.core.config import load_config
from scanner.core.db import Database
from scanner.gui import create_gui_app
from scanner.gui import workspace
from scanner.platform.auth import Auth


def _client(tmp_path):
    db = Database(str(tmp_path / "gui.db"))
    cfg = load_config("scanner/config.yaml")
    app = create_gui_app(db, Auth(db), cfg=cfg)
    return db, TestClient(app)


def test_gui_setup_login_and_pages(tmp_path):
    db, client = _client(tmp_path)
    try:
        assert client.get("/gui/login").status_code == 200
        r = client.post("/gui/api/setup", json={
            "username": "admin", "email": "admin@example.com",
            "password": "Str0ng!Passw0rd"})
        assert r.status_code == 200, r.text
        assert client.get("/gui").status_code == 200
        pages = ["dashboard", "assets", "attack-surface", "recon", "crawler",
                 "dns", "network", "email", "technologies", "apis",
                 "javascript", "findings", "workflows", "scans", "workers",
                 "reports", "risk", "timeline", "integrations", "users",
                 "settings"]
        for page in pages:
            r = client.get(f"/gui/api/page/{page}")
            assert r.status_code == 200, (page, r.text)
        assert client.get("/gui/api/search?q=example").status_code == 200
        assert client.get("/gui/api/health").json()["ok"] is True
    finally:
        db.close()


def test_gui_workstation_modules_and_task_control(tmp_path):
    db, client = _client(tmp_path)
    try:
        client.post("/gui/api/setup", json={
            "username": "admin", "email": "admin@example.com",
            "password": "Str0ng!Passw0rd"})
        assert client.get("/gui").text.count('data-page="') >= 35
        assert client.get("/gui").text.count('class="top-tabs"') == 1
        for module in workspace.MODULES:
            r = client.get(f"/gui/api/workspace/{module['id']}")
            assert r.status_code == 200, (module["id"], r.text)
            body = r.json()
            assert body["id"] == module["id"]
            assert "controls" in body and "config" in body and "status" in body
            assert client.get(f"/gui/api/module/{module['id']}/status").status_code == 200
            assert client.get(f"/gui/api/module/{module['id']}/results").status_code == 200
            assert client.get(f"/gui/api/module/{module['id']}/evidence").status_code == 200
        task_id = db.enqueue_task("gui.module.recon", {"module": "recon"}, "gui")
        r = client.post("/gui/api/workspace/recon/action",
                        json={"action": "pause", "task_id": task_id})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "paused"
        r = client.post("/gui/api/workspace/recon/action",
                        json={"action": "resume", "task_id": task_id})
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "queued"
    finally:
        db.close()


def test_gui_rbac_and_target(tmp_path):
    db, client = _client(tmp_path)
    try:
        client.post("/gui/api/setup", json={
            "username": "admin", "email": "admin@example.com",
            "password": "Str0ng!Passw0rd"})
        r = client.post("/gui/api/users", json={
            "username": "viewer", "email": "viewer@example.com",
            "password": "Viewer!Passw0rd", "role": "viewer"})
        assert r.status_code == 200, r.text
        r = client.post("/gui/api/targets", json={
            "value": "app.example.com", "type": "subdomain"})
        assert r.status_code == 200, r.text
        r = client.post("/gui/api/scope", json={
            "values": ["example.com", "*.example.org"], "target_type": "domain"})
        assert r.status_code == 200, r.text
        scope = r.json()
        assert len(scope["added"]) == 2
        assert {row["value"] for row in scope["scope_rules"]} >= {"example.com", "*.example.org"}
        r = client.post("/gui/api/assess", json={
            "program_id": scope["program_id"], "root": "app.adselect.net",
            "authorize": True, "modules": ["recon"]})
        assert r.status_code == 403, r.text
        client.post("/gui/api/logout")
        r = client.post("/gui/api/login", json={
            "username": "viewer", "password": "Viewer!Passw0rd"})
        assert r.status_code == 200, r.text
        assert client.get("/gui/api/page/users").status_code == 403
        assert client.get("/gui/api/page/dashboard").status_code == 200
    finally:
        db.close()