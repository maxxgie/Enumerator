import asyncio

import pytest

from scanner.engine_ecosystem.contracts import (
    EngineDescriptor,
    EngineExecutionResult,
    EngineType,
)
from scanner.engine_ecosystem.engines.permutation_engine import PermutationEngine
from scanner.engine_ecosystem.recon_pipeline import ReconPipeline


def _fake_subfinder(results_by_target=None, fail=False):
    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            if fail:
                raise RuntimeError("subfinder exploded")
            results = []
            for target in context.targets or []:
                for host in (results_by_target or {}).get(
                    target, [f"dev.{target}", f"api.{target}"]
                ):
                    results.append({"target": host, "asset": host})
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=results,
            )

    return FakeSubfinder()


def _permutation_engine(db, pid):
    descriptor = EngineDescriptor(
        engine_id="permutation",
        name="Permutation",
        version="1.0.0",
        engine_type=EngineType.RECON,
    )
    return PermutationEngine(descriptor, db=db, program_id=pid)


def _sources(db, pid):
    return db.list_recon_sources(pid)


def test_passive_skips_permutation(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": ["a.example.com", "b.example.com"]}),
            _permutation_engine(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder"]
    assert result.total == 2
    assert result.ok


def test_active_runs_permutation_and_persists(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": ["dev.example.com"]}),
            _permutation_engine(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="active"))
    assert {s.engine_id for s in result.engines} == {"subfinder", "permutation"}
    assert result.ok
    assert result.total >= 1

    kinds = {s.get("kind") for s in _sources(fresh_db, program_id)}
    assert "permutation" in kinds
    perm_source = next(s for s in _sources(fresh_db, program_id)
                       if s.get("kind") == "permutation")
    assert fresh_db.list_recon_results(perm_source["id"])


def test_active_disabled_source_skipped(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"recon_disabled_sources": ["permutation"]},
        engines=[
            _fake_subfinder({"example.com": ["a.example.com"]}),
            _permutation_engine(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="active"))
    assert [s.engine_id for s in result.engines] == ["subfinder"]
    assert result.ok


def test_out_of_scope_root_rejected(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[_fake_subfinder(), _permutation_engine(fresh_db, program_id)],
    )
    result = asyncio.run(pipe.run(["not-in-scope.com"], mode="active"))
    assert result.engines == []
    assert any("out-of-scope" in e for e in result.errors)
    assert not result.ok


def test_engine_failure_is_reported(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[_fake_subfinder(fail=True)],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert result.engines[0].status == "failed"
    assert not result.ok


def test_legacy_source_name_enables_engine(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"recon_enabled_sources": ["crtsh"]},
        engines=[_fake_subfinder({"example.com": ["x.example.com"]})],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder"]
    assert result.total == 1


def test_no_engines_selected_is_an_error(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"recon_disabled_sources": ["subfinder", "permutation"]},
        engines=[_fake_subfinder(), _permutation_engine(fresh_db, program_id)],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="active"))
    assert result.engines == []
    assert not result.ok


def _fake_dnsx(db, pid, results_by_target=None):
    class FakeDnsx:
        engine_id = "dnsx"

        def __init__(self):
            self.received_targets = []

        async def execute(self, context):
            self.received_targets = list(context.targets or [])
            results = []
            source_id = db.create_recon_source(pid, "dnsx", "dnsx_validation")
            try:
                for target in context.targets or []:
                    for host in (results_by_target or {}).get(target, [target]):
                        results.append({"target": host, "asset": host})
                        db.record_recon_result(source_id, host, 0.85, {})
                db.finish_recon_source(source_id, "completed", len(results))
            except Exception:
                db.finish_recon_source(source_id, "failed", len(results))
                raise
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="dnsx",
                status="completed",
                raw_results=results,
            )

    return FakeDnsx()


def test_dnsx_receives_subfinder_targets_and_persists(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": ["a.example.com", "b.example.com"]}),
            _fake_dnsx(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder", "dnsx"]
    assert result.ok
    # dnsx got subfinder's output as its input targets.
    dnsx = next(e for e in pipe._engines_override if e.engine_id == "dnsx")
    assert dnsx.received_targets == ["a.example.com", "b.example.com"]
    # dnsx persisted a recon source of kind "dnsx" with results.
    kinds = {s.get("kind") for s in fresh_db.list_recon_sources(program_id)}
    assert "dnsx" in kinds
    dnsx_source = next(s for s in fresh_db.list_recon_sources(program_id)
                       if s.get("kind") == "dnsx")
    assert fresh_db.list_recon_results(dnsx_source["id"])


def test_dnsx_falls_back_to_roots_when_subfinder_empty(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": []}),
            _fake_dnsx(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder", "dnsx"]
    assert result.ok
    dnsx = next(e for e in pipe._engines_override if e.engine_id == "dnsx")
    assert dnsx.received_targets == ["example.com"]
    assert fresh_db.list_recon_sources(program_id)


def test_dnsx_skipped_when_disabled(fresh_db, program_id):
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"recon_disabled_sources": ["dnsx"]},
        engines=[
            _fake_subfinder({"example.com": ["a.example.com"]}),
            _fake_dnsx(fresh_db, program_id),
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder"]
    assert result.ok
    assert not fresh_db.list_recon_sources(program_id)

# --- Regression: httpx output must flow to Technology Intel and Katana ----

def _fake_engine(engine_id, results):
    class FakeEngine:
        def __init__(self):
            self.engine_id = engine_id
            self.received_targets = None
            self.received_metadata = None

        async def execute(self, context):
            self.received_targets = list(context.targets or [])
            self.received_metadata = dict(context.metadata or {})
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=engine_id,
                status="completed",
                raw_results=list(results),
            )
    return FakeEngine()


def test_httpx_output_flows_to_technology_intel_and_katana(fresh_db, program_id):
    """httpx live URLs must reach Technology Intel and Katana in one pass.

    Regression for ReconPipeline.run resetting ``httpx_raw`` to [] after
    Step 3, which starved both downstream engines of targets.
    """
    httpx = _fake_engine(
        "httpx",
        [{"target": "a.example.com", "url": "https://a.example.com/"}],
    )
    tech = _fake_engine(
        "technology_intel",
        [{"target": "a.example.com", "technology": "nginx"}],
    )
    katana = _fake_engine(
        "katana",
        [{"endpoint": "https://a.example.com/admin"}],
    )
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": ["a.example.com"]}),
            httpx,
            tech,
            katana,
        ],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    engine_ids = [s.engine_id for s in result.engines]
    assert "httpx" in engine_ids
    assert "technology_intel" in engine_ids
    assert "katana" in engine_ids
    # Technology Intel consumed httpx output.
    assert tech.received_targets
    # Katana received the live URL produced by httpx (the regression).
    assert katana.received_targets == ["https://a.example.com/"]


def test_katana_receives_metadata_overrides(fresh_db, program_id):
    """Katana's depth/concurrency metadata is passed through the context."""
    katana = _fake_engine("katana", [{"endpoint": "https://a.example.com/"}])
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[
            _fake_subfinder({"example.com": ["a.example.com"]}),
            _fake_engine("httpx",
                         [{"target": "a.example.com",
                           "url": "https://a.example.com/"}]),
            katana,
        ],
    )
    asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert katana.received_metadata.get("katana_depth") == 2
    assert katana.received_metadata.get("katana_concurrency") == 10

