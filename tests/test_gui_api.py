"""Contract tests for the GUI REST API.

Every registry (module, subtab) must return HTTP 200 with a ``columns`` list.
A single test over the whole registry is what would have caught the hand-written
guess-table drift (D1). Tests run against an isolated temp DB + config; no real
scan is started and no live host is touched.
"""

import os
import shutil
import tempfile

import pytest
import yaml
from starlette.testclient import TestClient

from scanner.gui import workspace
from scanner.gui_server import create_gui_app

pytestmark = pytest.mark.slow

PASSWORD = "Password12345!"


def _build_app(tmp: str):
    db_path = os.path.join(tmp, "scanner.db")
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        yaml.safe_dump({}, fh)
    return create_gui_app(db_path=db_path, config_path=cfg_path,
                          dist_dir="gui/dist")


def _login(client: TestClient) -> None:
    resp = client.post("/api/gui/setup", json={
        "username": "admin", "email": "admin@localhost", "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    assert "gui_token" in client.cookies


def test_every_registry_module_and_subtab_returns_200_with_columns():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            resp = client.get("/api/modules")
            assert resp.status_code == 200, resp.text
            modules = resp.json()["modules"]
            assert len(modules) == len(workspace.MODULES)
            assert len(modules) >= 38

            checked = 0
            for module in modules:
                mid = module["id"]

                cfg = client.get(f"/api/modules/{mid}/config")
                assert cfg.status_code == 200, (mid, cfg.text)

                subtabs = module.get("subtabs") or []
                assert subtabs, f"module {mid} exposes no subtabs"

                for sub in subtabs:
                    sid = sub["id"]
                    resp = client.get(f"/api/modules/{mid}/subtabs/{sid}")
                    assert resp.status_code == 200, (mid, sid, resp.text)
                    body = resp.json()
                    assert "columns" in body, (mid, sid, "missing columns")
                    assert isinstance(body["columns"], list), (mid, sid)
                    checked += 1

            assert checked > 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_requires_session():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            assert client.get("/api/modules").status_code == 401
            assert client.get("/api/gui/me").status_code == 401
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_me_returns_role_permissions_for_ui_gating():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)
            me = client.get("/api/gui/me")
            assert me.status_code == 200, me.text
            user = me.json()["user"]
            # First-run setup creates an admin, which the UI uses to gate the
            # configuration-only tabs/subtabs.
            assert user["role"] == "admin"
            assert "*" in user["permissions"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_schedule_endpoints():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            assert client.get("/api/gui/schedule").status_code == 200

            created = client.post("/api/gui/schedule", json={
                "name": "nightly-recon", "cron": "0 2 * * *",
                "task_name": "recon"})
            assert created.status_code == 200, created.text
            assert created.json()["status"] == "ok"

            listed = client.get("/api/gui/schedule")
            assert listed.status_code == 200, listed.text

            run = client.post("/api/gui/schedule/run")
            assert run.status_code == 200, run.text
            assert run.json()["status"] == "ok"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_integrations_upsert():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            assert client.get("/api/gui/integrations").status_code == 200

            saved = client.post("/api/gui/integrations", json={
                "name": "slack-alerts", "type": "webhook",
                "endpoint": "https://hooks.example.com/x"})
            assert saved.status_code == 200, saved.text
            assert saved.json()["status"] == "saved"

            listed = client.get("/api/gui/integrations")
            names = [i.get("name") for i in listed.json().get("integrations", [])]
            assert "slack-alerts" in names

            # Upsert by name must not duplicate.
            client.post("/api/gui/integrations", json={"name": "slack-alerts",
                                                       "type": "webhook"})
            listed2 = client.get("/api/gui/integrations")
            names2 = [i.get("name") for i in listed2.json().get("integrations", [])]
            assert names2.count("slack-alerts") == 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_pipeline_module_and_stages():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            cfg = client.get("/api/modules/pipeline/config")
            assert cfg.status_code == 200, cfg.text

            stages = client.get("/api/modules/pipeline/subtabs/stages")
            assert stages.status_code == 200, stages.text
            body = stages.json()
            assert "columns" in body
            assert isinstance(body.get("rows", body.get("data")), list)

            # A program with an in-scope root is required to enqueue a run.
            created = client.post("/api/gui/programs", json={"name": "pipe-test"})
            assert created.status_code == 200, created.text
            result = created.json().get("result", {})
            pid = result.get("id") or (result.get("program") or {}).get("id")
            assert pid, created.text
            client.post(f"/api/gui/programs/{pid}/scope",
                        json={"kind": "allow", "target_type": "domain",
                              "value": "example.com"})

            run = client.post("/api/modules/pipeline/run",
                              json={"program_id": pid, "root": "example.com"})
            assert run.status_code == 200, run.text
            assert run.json().get("status") == "ok", run.text
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_evidence_list_and_detail():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            listed = client.get("/api/gui/evidence")
            assert listed.status_code == 200, listed.text
            items = listed.json().get("evidence", [])
            if items:
                detail = client.get(f"/api/gui/evidence/{items[0]['id']}")
                assert detail.status_code == 200, detail.text
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_gui_config_secrets_masked_and_preserved():
    tmp = tempfile.mkdtemp()
    try:
        app = _build_app(tmp)
        with TestClient(app) as client:
            _login(client)

            # Store secrets via POST (admin session).
            saved = client.post("/api/gui/config", json={
                "securitytrails_key": "st-secret-1",
                "censys_secret": "censys-secret-1",
                "ai_api_key": "ai-secret-1",
                "concurrency": 42,
                "notify": {"slack_webhook": "https://hooks.example/SECRET"},
            })
            assert saved.status_code == 200, saved.text
            assert saved.json().get("status") == "ok", saved.text

            # GET masks values but reports configured flags.
            got = client.get("/api/gui/config")
            assert got.status_code == 200, got.text
            body = got.json()
            settings = body["config"]["settings"]
            assert settings["securitytrails_key"] is None
            assert settings["censys_secret"] is None
            assert settings["ai_api_key"] is None
            assert settings["notify"]["slack_webhook"] is None
            assert body["secrets_configured"]["securitytrails_key"] is True
            assert body["secrets_configured"]["notify.slack_webhook"] is True
            assert body["secrets_configured"]["virustotal_key"] is False
            assert settings["concurrency"] == 42

            # POST with empty secrets preserves stored values; other edits apply.
            saved2 = client.post("/api/gui/config", json={
                "securitytrails_key": "", "censys_secret": None,
                "concurrency": 43,
                "notify": {"slack_webhook": ""},
            })
            assert saved2.json().get("status") == "ok", saved2.text
            cfg_path = os.path.join(tmp, "config.yaml")
            with open(cfg_path, encoding="utf-8") as fh:
                on_disk = yaml.safe_load(fh)["settings"]
            assert on_disk["securitytrails_key"] == "st-secret-1"
            assert on_disk["censys_secret"] == "censys-secret-1"
            assert on_disk["ai_api_key"] == "ai-secret-1"
            assert on_disk["notify"]["slack_webhook"] == \
                "https://hooks.example/SECRET"
            assert on_disk["concurrency"] == 43

            # Explicit sentinel clears a secret.
            cleared = client.post("/api/gui/config", json={
                "securitytrails_key": "__enumerator_clear__"})
            assert cleared.json().get("status") == "ok", cleared.text
            with open(cfg_path, encoding="utf-8") as fh:
                on_disk = yaml.safe_load(fh)["settings"]
            assert not on_disk.get("securitytrails_key")
            assert on_disk["censys_secret"] == "censys-secret-1"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)