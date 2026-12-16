import os
import tempfile

from scanner.cli import catalog, discovery
from scanner.cli.engagement import create_engagement
from scanner.cli.menu import run_console
from scanner.cli.runstore import RunStore
from scanner.core.db import Database


def _engagement(tmp):
    return create_engagement(
        ["example.com"],
        base_dir=os.path.join(tmp, "workspaces"),
        config_path=os.path.join(tmp, "config.yaml"),
        db_path=os.path.join(tmp, "scanner.db"),
        name="op-engagement",
    )


def test_catalog_lists_real_workflow_modules_and_presets():
    cards = catalog.workflow_cards()
    names = {c.name for c in cards}
    assert {"recon", "takeover", "report", "security"} <= names
    quick = catalog.preset("quick")
    assert quick is not None
    assert catalog.expand(quick.modules, None)[0] == "recon"
    # dependency expansion pulls recon before takeover/report
    expanded = catalog.expand(["takeover"], None)
    assert expanded.index("recon") < expanded.index("takeover")


def test_runstore_records_history_and_resume_state():
    tmp = tempfile.mkdtemp()
    eng = _engagement(tmp)
    db = Database(eng.db_path)
    store = RunStore(db)
    run_id = store.start(eng.program_id, eng.roots[0],
                         ["recon", "takeover", "report"], label="t")
    store.append(run_id, {"module": "recon", "status": "completed"})
    store.append(run_id, {"module": "takeover", "status": "failed",
                          "error": "boom"})
    record = store.get(run_id)
    assert record["status"] == "running"
    assert store.pending(run_id) == ["takeover", "report"]
    store.finish(run_id, "failed")
    assert store.get(run_id)["status"] == "failed"
    history = store.list(program_id=eng.program_id)
    assert history and history[0]["id"] == run_id
    assert store.clear(run_id) is True
    assert store.get(run_id) is None
    db.close()


def test_discovery_scope_and_memory_roundtrip():
    tmp = tempfile.mkdtemp()
    eng = _engagement(tmp)
    db = Database(eng.db_path)
    before = {r["value"] for r in db.list_scope_rules(eng.program_id)}
    rule_id = discovery.add_scope(db, eng.program_id, "allow", "domain",
                                  "api.example.com")
    after = {r["value"] for r in db.list_scope_rules(eng.program_id)}
    assert "api.example.com" in after - before
    assert discovery.remove_scope(db, eng.program_id, rule_id) is True
    # recent memory writes into workspaces/.recent.json under cwd
    cwd = os.getcwd()
    os.chdir(tmp)
    try:
        discovery.remember_engagement(eng.slug)
        assert eng.slug in discovery.recent_engagements()
    finally:
        os.chdir(cwd)
    db.close()


def test_guided_workflow_runs_modules_through_engine(tmp_path, monkeypatch):
    eng = _engagement(str(tmp_path))
    from scanner.cli.workflow import InteractiveWorkflow

    db = Database(eng.db_path)
    wf = InteractiveWorkflow(db, eng)
    calls = {}

    def fake_run_modules(database, pid, root, modules, cfg, scope, audit,
                         metrics, fpdb, output_dir=None, force=False,
                         checks=None, strict=False):
        calls["modules"] = list(modules)
        calls["force"] = force
        return [{"module": m, "status": "completed", "result": {},
                 "error": None} for m in modules]

    import scanner.workflow as wf_pkg
    monkeypatch.setattr(wf_pkg, "run_modules", fake_run_modules)
    out = wf.run_modules(["takeover"], force=True, label="unit")
    assert calls["modules"][0] == "recon"  # dependency expanded
    assert calls["force"] is True
    assert out["results"] and out["results"][0]["status"] == "completed"
    store = RunStore(db)
    assert store.get(out["run_id"])["status"] == "completed"
    db.close()


def test_menu_has_new_operator_entries_and_exits():
    tmp = tempfile.mkdtemp()
    eng = _engagement(tmp)
    run_console(eng, iter(["0"]).__next__, max_iterations=1)
    from scanner.cli.menu import MAIN_MENU
    keys = {k for k, _ in MAIN_MENU}
    assert {"14", "16", "17"} <= keys


def test_history_and_asset_history_dispatch_to_distinct_backends(monkeypatch):
    # Regression: a duplicate _history definition once shadowed the
    # workflow run-history handler, so main-menu "17" showed asset
    # history and run history was unreachable.
    from types import SimpleNamespace

    from scanner.cli import menu as menu_module
    from scanner.cli.menu import ConsoleApp

    app = ConsoleApp(input_func=lambda prompt="": "")
    calls = []
    app.wf = SimpleNamespace(
        run_history=lambda: calls.append("run_history") or [])
    app._history()
    assert calls == ["run_history"]

    seen = {}

    def _list_asset_history(pid):
        seen["pid"] = pid
        return []

    app.db = SimpleNamespace(list_asset_history=_list_asset_history)
    app.engagement = SimpleNamespace(program_id=7)
    monkeypatch.setattr(menu_module.display, "table",
                        lambda *a, **k: seen.setdefault("table", a[0]))
    app._asset_history()
    assert seen["pid"] == 7
    assert seen["table"] == "Asset history"