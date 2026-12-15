"""Tests for source-code-assisted assessment."""

import asyncio
import json
import os
import tempfile
from pathlib import Path
from types import SimpleNamespace

from scanner.platform.source_assessment import SourceAssessmentEngine


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from conftest import make_database

    db = make_database(os.path.join(tempfile.mkdtemp(), "src.db"))
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


VIEWS = '''
from flask import request, render_template_string
import subprocess


@app.route("/users", methods=["GET"])
def users():
    uid = request.args.get("id")
    q = "SELECT * FROM users WHERE id=" + uid
    cursor.execute(q)
    cursor.execute("SELECT * FROM users WHERE id=%s", (uid,))
    host = request.args.get("host")
    subprocess.run(["ping", host])
    return "ok"


@app.route("/safe")
def safe():
    uid = int(request.args.get("id"))
    cursor.execute("SELECT * FROM users WHERE id=" + str(uid))
    return "ok"


@app.get("/things/{thing_id}")
def thing(thing_id: str):
    return cursor.execute("SELECT * FROM t WHERE name='" + thing_id + "'")


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return render_template_string("Hi " + name)
'''

SERVER_JS = '''
app.get("/items/:id", (req, res) => {
  const id = req.params.id;
  db.query(`SELECT * FROM items WHERE id=${id}`);
  exec("ls " + req.query.dir);
});
'''

JAVA = '''
package demo;
public class UserController {
  @GetMapping("/accounts")
  public String accounts(HttpServletRequest request) throws Exception {
    String id = request.getParameter("id");
    return em.createQuery("SELECT u FROM User u WHERE u.id=" + id).toString();
  }
}
'''

PHP = '''<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id=" . $id);
echo $_GET['name'];
'''

GO = '''package main

func orders(w http.ResponseWriter, r *http.Request) {
\tid := r.URL.Query().Get("id")
\trows, _ := db.Query("SELECT * FROM orders WHERE id=" + id)
\t_ = rows
}

func main() { http.HandleFunc("/orders/{id}", orders) }
'''


def _write_app(root: Path) -> Path:
    app = root / "app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "views.py").write_text(VIEWS, encoding="utf-8")
    (app / "server.js").write_text(SERVER_JS, encoding="utf-8")
    (app / "UserController.java").write_text(JAVA, encoding="utf-8")
    (app / "query.php").write_text(PHP, encoding="utf-8")
    (app / "main.go").write_text(GO, encoding="utf-8")
    (app / "config.py").write_text(
        'API_KEY = "sk-live-9f8e7d6c5b4a3210"\n', encoding="utf-8")
    return app


def _seed_profile(db, pid):
    return db.upsert_endpoint_profile(
        pid, "http://shop.test/users?id=1", "GET",
        {"classifications": [], "params": []})


def test_python_ast_taint_sanitizer_and_parameterized(tmp_path):
    app = _write_app(tmp_path)
    db, pid = _db()
    out = SourceAssessmentEngine.for_program(db, pid).analyse(
        app, record=False)
    sinks = {(s["file"], s["sink_kind"], s["tainted"]): s
             for s in out["sinks"] if s["file"] == "views.py"}
    sql_tainted = [s for s in out["sinks"]
                   if s["file"] == "views.py"
                   and s["sink_kind"] == "sql_injection" and s["tainted"]]
    # Concatenated query + FastAPI route-parameter query are tainted.
    assert len(sql_tainted) >= 2
    assert any(str(s["route"]).startswith("/things") for s in sql_tainted)
    # Parameterised (%s + bound args) and int()-sanitised queries remain
    # as untainted sink leads, not tainted flows.
    sql_clean = [s for s in out["sinks"]
                 if s["file"] == "views.py"
                 and s["sink_kind"] == "sql_injection" and not s["tainted"]]
    assert len(sql_clean) >= 2
    assert out["by_sink_kind"].get("command_execution", 0) >= 1
    xss = [s for s in out["sinks"] if s["sink_kind"] == "reflected_xss"]
    assert xss and xss[0]["category"] == "reflected_xss_surface"
    secret = [s for s in out["sinks"]
              if s["sink_kind"] == "credential_literal"]
    assert secret and secret[0]["category"] == "information_disclosure"
    db.close()


def test_generic_languages_js_java_php_go(tmp_path):
    app = _write_app(tmp_path)
    db, pid = _db()
    out = SourceAssessmentEngine.for_program(db, pid).analyse(app)
    by_file_kind = {(s["file"], s["sink_kind"]): s["tainted"]
                    for s in out["sinks"]}
    assert by_file_kind.get(("server.js", "sql_injection")) is True
    assert by_file_kind.get(("server.js", "command_execution")) is True
    assert by_file_kind.get(("UserController.java", "sql_injection")) \
        is True
    assert by_file_kind.get(("query.php", "sql_injection")) is True
    assert by_file_kind.get(("query.php", "reflected_xss")) is True
    assert by_file_kind.get(("main.go", "sql_injection")) is True
    assert out["files_by_language"].get("go") == 1
    assert out["routes_found"] >= 4
    db.close()


def test_correlation_record_and_idempotency(tmp_path):
    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    engine = SourceAssessmentEngine.for_program(db, pid)

    out = engine.analyse(app, record=True)
    assert out["correlated_sinks"] >= 2
    assert out["hypotheses_recorded"] >= 1
    assert out["decisions_recorded"] >= 1
    hyps = db.list_hypotheses(pid, category="injection_surface")
    assert hyps and hyps[0]["url"] == "http://shop.test/users?id=1"
    assert hyps[0]["profile_id"] is not None
    signals = hyps[0]["signals"]
    assert signals and all(s["file"] == "views.py" for s in signals)

    rows = db.list_source_sinks(pid)
    assert rows and any(r["tainted"] for r in rows)

    again = engine.analyse(app, record=True)
    assert again["decisions_recorded"] == 0
    assert again["decisions_existing"] >= 1
    assert len(db.list_hypotheses(pid, category="injection_surface")) \
        == len(hyps)
    db.close()


def test_uncorrelated_sinks_decision_only(tmp_path):
    app = _write_app(tmp_path)
    db, pid = _db()
    out = SourceAssessmentEngine.for_program(db, pid).analyse(
        app, record=True)
    assert out["correlated_sinks"] == 0
    assert out["hypotheses_recorded"] == 0
    assert out["decisions_recorded"] >= 1
    assert db.list_hypotheses(pid) == []
    db.close()


def test_missing_path_raises(tmp_path):
    db, pid = _db()
    engine = SourceAssessmentEngine.for_program(db, pid)
    try:
        engine.analyse(tmp_path / "nope")
    except ValueError as exc:
        assert "not a directory" in str(exc)
    else:
        raise AssertionError("expected ValueError")
    db.close()


def test_ingest_skips_vendor_binary_and_oversize(tmp_path):
    app = _write_app(tmp_path)
    vendor = app / "node_modules"
    vendor.mkdir()
    (vendor / "evil.js").write_text(
        'db.query("x" + req.query.q);\n', encoding="utf-8")
    (app / "blob.js").write_bytes(b"\x00\x01\x02binary")
    db, pid = _db()
    out = SourceAssessmentEngine.for_program(db, pid).analyse(app)
    files = {s["file"] for s in out["sinks"]}
    assert "node_modules/evil.js" not in files
    assert "blob.js" not in files
    assert out["files_scanned"] >= 5

    tiny = SourceAssessmentEngine.for_program(
        db, pid, {"source_max_file_bytes": 10})
    out2 = tiny.analyse(app)
    assert out2["files_scanned"] == 0
    assert out2["sinks_found"] == 0
    db.close()


def test_semgrep_result_parsing_and_no_config(tmp_path):
    from scanner.platform.source_assessment.analyzers import (
        parse_semgrep_results,
        run_semgrep,
    )

    root = tmp_path
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    payload = {"results": [{
        "check_id": "python.django.security.injection.sql",
        "path": str(root / "a.py"),
        "start": {"line": 3},
        "extra": {"message": "SQL injection sink", "language": ["python"]},
    }, {
        "check_id": "js.xss.reflected",
        "path": str(root / "b.js"),
        "start": {"line": 7},
        "extra": {"message": "reflected XSS"},
    }]}
    sinks = parse_semgrep_results(payload, root)
    assert [s.sink_kind for s in sinks] == ["sql_injection",
                                           "reflected_xss"]
    assert sinks[0].language == "python"
    assert sinks[0].category == "injection_surface"

    status, found = run_semgrep(root, None)
    assert status["ran"] is False and found == []


def test_planner_consumes_source_hypothesis(tmp_path):
    from scanner.platform.vuln.hypotheses import TestPlanner

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    SourceAssessmentEngine.for_program(db, pid).analyse(app, record=True)
    hyps = db.list_hypotheses(pid)
    plan = TestPlanner().plan_for_profile(
        {"url": "http://shop.test/users", "method": "GET",
         "classifications": [], "params": [], "auth_required": "yes"},
        hypotheses=hyps)
    steps = {(s["engine"], s["kind"]) for s in plan["steps"]}
    assert ("vuln_research", "audit_discovered") in steps
    db.close()


def test_workflow_module_skip_and_run(tmp_path):
    from scanner.workflow.workflows import MODULES, source_assessment

    spec = next(m for m in MODULES if m.name == "source_assessment")
    assert spec.dependencies == ["research"]

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    skipped = asyncio.run(source_assessment(
        SimpleNamespace(db=db, program_id=pid, cfg_dict={})))
    assert skipped["skipped"] is True

    out = asyncio.run(source_assessment(SimpleNamespace(
        db=db, program_id=pid, cfg_dict={"source_path": str(app)})))
    assert out["sinks_found"] >= 1
    assert out["hypotheses_recorded"] >= 1
    db.close()


def test_reasoner_surfaces_source_assessment(tmp_path):
    from scanner.platform.contracts.reasoning import AssessmentReasoner

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    dry = AssessmentReasoner(db).assess(pid, record=False,
                                        source_path=str(app))
    src = dry["source_assessment"]
    assert src["sinks_found"] >= 1
    assert src["stored"]["source_hypotheses"] == 0
    recorded = AssessmentReasoner(db).assess(pid, record=True,
                                             source_path=str(app))
    assert recorded["source_assessment"]["hypotheses_recorded"] >= 1
    assert recorded["source_assessment"]["stored"]["stored_sinks"] >= 1
    db.close()


def test_cli_source_assessment_dry_run_and_record(tmp_path):
    from click.testing import CliRunner

    from scanner.main import cli

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    db_path = db.path
    db.close()

    runner = CliRunner()
    dry = runner.invoke(cli, ["research", "source-assessment",
                              "--program", str(pid), "--path", str(app),
                              "--db", db_path])
    assert dry.exit_code == 0, dry.output
    assert "Dry run" in dry.output
    assert "Sinks:" in dry.output

    out = runner.invoke(cli, ["research", "source-assessment",
                              "--program", str(pid), "--path", str(app),
                              "--db", db_path, "--record", "--json"])
    assert out.exit_code == 0, out.output
    data = json.loads(out.output[out.output.index("{"):])
    assert data["hypotheses_recorded"] >= 1
    assert data["correlated_sinks"] >= 1


def _api_keys(db, admin="sa-admin", viewer="sa-viewer"):
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.auth.auth import Auth

    auth = Auth(db)
    auth.create_user(admin, f"{admin}@example.com", "Str0ng!Passw0rd",
                     role="admin")
    auth.create_user(viewer, f"{viewer}@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        keys = {u.username: u.api_key for u in s.execute(
            select(User).where(User.username.in_([admin, viewer])
                               )).scalars().all()}
    return auth, keys[admin], keys[viewer]


def test_api_source_assessment_manual_routes_and_gates(tmp_path):
    from scanner.platform.api.api import API

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    auth, admin_key, viewer_key = _api_keys(db)
    api = API(db, auth)
    admin = {"X-API-Key": admin_key}
    viewer = {"X-API-Key": viewer_key}

    status, _ = api.handle("GET", "/api/intelligence/source-assessment",
                           {}, None)
    assert status == 401

    status, body = api.handle(
        "POST",
        f"/api/intelligence/source-assessment?program_id={pid}"
        f"&path={app}",
        viewer, {})
    assert status == 403

    status, body = api.handle(
        "POST",
        f"/api/intelligence/source-assessment?program_id={pid}"
        f"&path={app}",
        admin, {})
    assert status == 200, body
    assert body["sinks_found"] >= 1
    assert body["hypotheses_recorded"] >= 1

    status, body = api.handle(
        "GET", f"/api/intelligence/source-assessment?program_id={pid}",
        admin, None)
    assert status == 200
    assert body["source_sinks"]
    assert body["counts"]["stored_sinks"] >= 1
    db.close()


def test_api_source_assessment_fastapi_routes_and_gates(tmp_path):
    from fastapi.testclient import TestClient

    from scanner.platform.api.api import create_app

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    auth, admin_key, viewer_key = _api_keys(db, "fa-sa-admin",
                                            "fa-sa-viewer")
    client = TestClient(create_app(db, auth))
    admin = {"X-API-Key": admin_key}
    viewer = {"X-API-Key": viewer_key}

    assert client.get("/intelligence/source-assessment",
                      params={"program_id": pid}).status_code == 401
    resp = client.get("/intelligence/source-assessment",
                      params={"program_id": pid}, headers=admin)
    assert resp.status_code == 200, resp.text
    assert resp.json()["counts"]["stored_sinks"] == 0

    resp = client.post("/intelligence/source-assessment",
                       params={"program_id": pid, "path": str(app)},
                       headers=viewer)
    assert resp.status_code == 403
    resp = client.post("/intelligence/source-assessment",
                       params={"program_id": pid, "path": str(app)},
                       headers=admin)
    assert resp.status_code == 200, resp.text
    assert resp.json()["hypotheses_recorded"] >= 1
    assert db.list_hypotheses(pid, category="injection_surface")
    db.close()


def test_dashboard_and_gui_workspace_source_assessment(tmp_path):
    from scanner.gui import workspace
    from scanner.reporting import dashboard

    app = _write_app(tmp_path)
    db, pid = _db()
    _seed_profile(db, pid)
    SourceAssessmentEngine.for_program(db, pid).analyse(app, record=True)

    model = dashboard.page(db, pid, "source_assessment", "admin")
    assert model["total"] >= 1
    assert model["rows"][0]["file"] == "views.py"
    overview = dashboard.page(db, pid, "overview", "admin")
    assert overview["rows"][0]["source_sinks"] >= 1

    spec = workspace.MODULE_BY_ID.get("source-assessment")
    assert spec is not None
    assert spec["start"]["modules"] == ["source_assessment"]
    loaded = workspace.load(db, pid, {}, "source-assessment")
    assert loaded["cards"]
    subtabs = {s["id"]: s for s in loaded["subtabs"]}
    assert {"sinks", "hypotheses"} <= set(subtabs)
    for sub in subtabs.values():
        assert sub["result"]["columns"]
    assert subtabs["sinks"]["result"]["rows"]
    db.close()
