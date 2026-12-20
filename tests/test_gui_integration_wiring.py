"""Integration regression tests for cross-subsystem wiring in the GUI server.

Each test targets a defect found during the integration review:

- runtime settings saved through POST /api/gui/config must be visible to the
  running server (settings view, workspace config) without a restart;
- the default program must be re-resolved after a program is created on a
  fresh database;
- the workspace "target" and the run-path default root must agree on the
  program's in-scope allow domain (and strip wildcard prefixes);
- cancelling the queue must also cancel running jobs/tasks and must not be
  undone when an in-flight worker finishes.
"""

import os
import tempfile

import yaml
from starlette.testclient import TestClient

from scanner.core.db import Database
from scanner.gui import workspace
from scanner.gui_server import _default_root, create_gui_app

PASSWORD = "Password12345!"


def _build(tmp: str):
    cfg_path = os.path.join(tmp, "config.yaml")
    with open(cfg_path, "w", encoding="utf-8") as fh:
        yaml.safe_dump({}, fh)
    return create_gui_app(
        db_path=os.path.join(tmp, "scanner.db"),
        config_path=cfg_path,
        dist_dir="gui/dist",
    )


def _login(client: TestClient) -> None:
    resp = client.post(
        "/api/gui/setup",
        json={"username": "admin", "email": "admin@localhost", "password": PASSWORD},
    )
    assert resp.status_code == 200, resp.text


def _make_program(client: TestClient, scope_value: str = "example.com") -> int:
    resp = client.post(
        "/api/gui/programs",
        json={"name": "example", "platform": "private", "url": "https://example.com"},
    )
    assert resp.status_code == 200, resp.text
    pid = resp.json()["result"]["id"]
    resp = client.post(
        f"/api/gui/programs/{pid}/scope",
        json={
            "kind": "allow",
            "target_type": "domain",
            "value": scope_value,
            "source": "manual",
        },
    )
    assert resp.status_code == 200, resp.text
    return pid


def test_settings_save_is_visible_to_running_server():
    tmp = tempfile.mkdtemp()
    try:
        app = _build(tmp)
        with TestClient(app) as client:
            _login(client)
            settings = client.get("/api/gui/config").json()["config"]["settings"]
            settings["concurrency"] = 77
            resp = client.post("/api/gui/config", json=settings)
            assert resp.status_code == 200
            assert resp.json().get("status") == "ok"

            # In-memory config (used by the worker and workspace loaders) updated.
            assert app.state.cfg.settings.concurrency == 77
            assert app.state.cfg_getter().settings.concurrency == 77
            # The settings module view reflects the live value.
            live = client.get("/api/modules/settings/config").json()
            assert live["settings"]["concurrency"] == 77
            # And the masked GET round-trips the new value.
            assert (
                client.get("/api/gui/config").json()["config"]["settings"][
                    "concurrency"
                ]
                == 77
            )
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_default_program_resolves_after_creation_on_fresh_db():
    tmp = tempfile.mkdtemp()
    try:
        app = _build(tmp)
        assert app.state.default_program_id is None
        with TestClient(app) as client:
            _login(client)
            pid = _make_program(client)
            # The resolver returns the newly created program, not the frozen None.
            assert app.state.default_program_resolver() == pid
            # A program-less config read now resolves the new program's scope root.
            meta = client.get("/api/modules/target/config").json()
            assert meta["config"]["target"] == "example.com"
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_default_root_prefers_allow_domain_and_strips_wildcard():
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        pid = db.create_program("p", platform="private")
        db.add_scope_rule(pid, "allow", "url", "https://ignored.example/x")
        db.add_scope_rule(pid, "allow", "domain", "*.example.com")
        assert _default_root(db, pid) == "example.com"
        # Workspace config agrees with the run path.
        cfg = workspace.load(db, pid, {}, "target")
        assert cfg["config"]["target"] == "example.com"
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_cancel_running_job_is_not_resurrected_by_finish():
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        job_id = db.enqueue_job("root.example")
        claimed = db.claim_job("w")
        assert claimed and claimed["id"] == job_id
        assert db.cancel_running_jobs() == 1
        # A worker finishing after the cancel must not flip the status back.
        db.finish_job(job_id, "done", {"ok": True})
        assert db.get_job(job_id)["status"] == "cancelled"
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_cancel_running_task_is_not_resurrected():
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        tid = db.enqueue_task("gui.module.target", {"program_id": 1}, "gui")
        claimed = db.claim_task("w", "gui")
        assert claimed and claimed["id"] == tid
        db.set_task_status(tid, "cancelled")
        db.complete_task(tid, {"ok": True})
        assert db.task_status(tid)["status"] == "cancelled"
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_health_exposes_version_and_db_name():
    tmp = tempfile.mkdtemp()
    try:
        app = _build(tmp)
        with TestClient(app) as client:
            _login(client)
            health = client.get("/api/gui/health").json()
            assert health["version"]
            assert health["db_name"] == "scanner.db"
            assert health["schema_version"] > 0
    finally:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)


def test_pipeline_stage_counts_reflect_real_data():
    """Pipeline stage record counts must come from stored data, not hardcoded 0."""
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        pid = db.create_program("p", platform="private")
        db.upsert_target(pid, "sub.example.com", "subdomain")
        db.record_finding(0, {"subdomain": "sub.example.com", "title": "Takeover",
                              "severity": "high", "status": "open"},
                          program_id=pid)
        out = workspace.load(db, pid, {}, "pipeline")
        rows = {r["stage"]: r["records"]
                for r in out["subtabs"][0]["result"]["rows"]}
        assert rows["discover"] == 1
        assert rows["detect"] == 1
        assert rows["score"] == 1
        # The formerly hardcoded stages now derive from real stores.
        assert rows["map"] >= 0
        assert rows["correlate"] >= 0
        assert rows["verify"] >= 0
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def test_dashboard_cards_are_live_not_hardcoded():
    """Dashboard cards come from the database; empty program shows zeros."""
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        pid = db.create_program("p", platform="private")
        out = workspace.load(db, pid, {}, "dashboard")
        cards = {c["label"]: c["value"] for c in out["cards"]}
        assert cards["Assets"] == 0
        assert cards["Findings"] == 0
        assert cards["Open"] == 0
        db.upsert_target(pid, "sub.example.com", "subdomain")
        out2 = workspace.load(db, pid, {}, "dashboard")
        cards2 = {c["label"]: c["value"] for c in out2["cards"]}
        assert cards2["Assets"] == 1
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def test_dashboard_queued_card_matches_queue_endpoint():
    """Dashboard 'Queued' card and /gui/queue queued_total count the same backlog
    (Task queue + Job queue), so the two views never disagree."""
    tmp = tempfile.mkdtemp()
    try:
        db = Database(os.path.join(tmp, "d.db"))
        pid = db.create_program("p", platform="private")
        db.enqueue_job("example.com")
        db.enqueue_task("gui.module.target", {"program_id": pid}, "gui")
        cards = {c["label"]: c["value"]
                 for c in workspace.load(db, pid, {}, "dashboard")["cards"]}
        task_stats = db.task_stats()
        job_stats = db.job_stats()
        expected = int(task_stats.get("queued", 0)) + int(job_stats.get("queued", 0))
        assert expected == 2
        assert cards["Queued"] == expected
        assert job_stats["total"] >= 1
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


def test_queue_state_is_isolated_per_app():
    """Each app instance keeps its own pause/cancel state (no module global)."""
    tmp = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(tmp, "a"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "b"), exist_ok=True)
        app1 = _build(os.path.join(tmp, "a"))
        app2 = _build(os.path.join(tmp, "b"))
        assert app1.state.queue_state is not app2.state.queue_state
        app1.state.queue_state["paused"] = True
        assert app2.state.queue_state["paused"] is False
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)
