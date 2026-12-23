

# --- Regression: GUI button -> EngineManager execution routing ------------

import asyncio as _asyncio

from scanner.engine_ecosystem.manager import EngineManager
from scanner.engine_ecosystem import recon_pipeline as _rpm
from scanner.engine_ecosystem.recon_pipeline import ReconPipelineResult


def test_gui_recon_button_routes_through_engine_manager(monkeypatch, fresh_db, program_id):
    """POST /api/modules/recon/run -> task queue -> module_runner.execute ->
    ReconPipeline -> EngineManager.execute_engine.

    Proves a GUI recon click executes engines through EngineManager rather
    than launching binaries directly.
    """
    calls = []

    class SpyManager(EngineManager):
        async def execute_engine(self, engine_id, context):
            calls.append((engine_id, context.program_id))
            raise RuntimeError("stop-after-spy")

    monkeypatch.setattr(_rpm, "EngineManager", SpyManager)

    # Run the module executor directly (the handler a queued button click
    # dispatches to) against a program with an in-scope root.
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    fresh_db.upsert_target(program_id, "example.com", "domain")
    from scanner.gui import module_runner
    cfg = {"recon_mode": "passive", "settings": {}}
    try:
        module_runner.execute(fresh_db, program_id, "recon", "example.com",
                              cfg, mode="passive")
    except Exception:
        pass
    # At least one engine execution went through EngineManager.execute_engine
    # and carried the program_id from the button's request.
    assert calls, "no engine was executed through EngineManager"
    assert all(pid == program_id for _eid, pid in calls)
    assert {eid for eid, _ in calls} >= {"subfinder"}


def test_gui_recon_root_override_wins_over_execution_context(
        monkeypatch, fresh_db, program_id):
    seen = []

    async def fake_run(self, roots, mode="passive"):
        seen.append((roots, mode))
        return ReconPipelineResult(roots=roots, mode=mode, total=0)

    monkeypatch.setattr(_rpm.ReconPipeline, "run", fake_run)

    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import recon

    ctx = WorkflowContext(
        db=fresh_db,
        program_id=program_id,
        root="example.com",
        cfg_dict={"gui_root": "demo.owasp-juice.shop"},
        scope=object(),
        audit=None,
        metrics=None,
        fpdb=None,
        force=True,
    )
    result = _asyncio.run(recon(ctx))

    assert seen == [(["demo.owasp-juice.shop"], "passive")]
    assert result["root"] == "demo.owasp-juice.shop"


def test_gui_module_runner_propagates_selected_root(
        monkeypatch, fresh_db, program_id):
    captured = {}

    def fake_run_modules(db, pid, root, modules, cfg_dict, *args, **kwargs):
        captured["root"] = root
        captured["cfg_dict"] = cfg_dict
        return []

    monkeypatch.setattr(
        "scanner.workflow.engine.run_modules", fake_run_modules)

    from scanner.gui import module_runner

    module_runner.execute(
        fresh_db, program_id, "recon", "demo.owasp-juice.shop",
        {"settings": {}}, mode="passive")

    assert captured["root"] == "demo.owasp-juice.shop"
    assert captured["cfg_dict"]["gui_root"] == "demo.owasp-juice.shop"
