

# --- Regression: GUI button -> EngineManager execution routing ------------

import asyncio as _asyncio

from scanner.engine_ecosystem.manager import EngineManager
from scanner.engine_ecosystem import recon_pipeline as _rpm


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
