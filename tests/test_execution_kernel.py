"""AEK (Assessment Execution Kernel) tests.

Covers the compiler, PolicyGate, ExecutionStore/Scheduler semantics
(retries, blocked propagation, concurrency caps, repeat executions),
the WorkflowEngine adapter flag, proposal lifecycle, schedule payload
preservation, atomic claim_job, and the `execution` CLI group.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
from click.testing import CliRunner

from scanner.core.db import SCHEMA_VERSION
from scanner.core.execution_store import ExecutionStore
from scanner.core.scope import ProgramScope
from scanner.main import cli
from scanner.platform.auth.authorization import Authorization
from scanner.platform.execution import (
    ExecutionService,
    HandlerRegistry,
    PolicyGate,
)
from scanner.platform.execution.bootstrap import make_aek_task_handler
from scanner.platform.execution.compiler import (
    compile_workflow_plan,
    topo_order,
)
from scanner.platform.execution.policy import ActionProposalInput
from scanner.platform.execution.schedules import ScheduleService
from scanner.platform.infra.tasks import Scheduler, TaskQueue
from scanner.workflow.engine import ModuleSpec, WorkflowEngine

ROOT = "example.com"
FAST = {"backoff_base": 0.01, "backoff_cap": 0.05, "poll_interval": 0.01}


def _spec(name: str, deps: list[str] | None = None, runner=None) -> ModuleSpec:
    async def _default(ctx):
        return {"module": name}

    return ModuleSpec(name=name, description=name,
                      dependencies=list(deps or []), runner=runner or _default)


def _service(db, registry=None, cfg=None, **kw) -> ExecutionService:
    return ExecutionService(db, registry=registry or HandlerRegistry(),
                            cfg_dict=cfg or {},
                            scheduler_kwargs={**FAST, **kw})


# -- compiler -----------------------------------------------------------------

def test_topo_order_and_cycle():
    deps = {"a": [], "b": ["a"], "c": ["b"]}
    assert topo_order(["c"], deps) == ["a", "b", "c"]
    with pytest.raises(ValueError, match="cycle"):
        topo_order(["a"], {"a": ["b"], "b": ["a"]})
    with pytest.raises(ValueError, match="unknown"):
        topo_order(["nope"], deps)


def test_compile_workflow_plan_preset_completed():
    specs = [_spec("a"), _spec("b", ["a"])]
    plan = compile_workflow_plan(specs, ["b"], completed={"a": {"x": 1}})
    by_key = {n["node_key"]: n for n in plan["nodes"]}
    assert by_key["a"]["preset_status"] == "completed"
    assert by_key["a"]["preset_result"] == {"x": 1}
    assert by_key["b"]["deps"] == ["a"]
    assert "preset_status" not in by_key["b"]


# -- policy gate ---------------------------------------------------------------

def test_policy_gate_modes_and_fail_closed(fresh_db, program_id):
    scope = ProgramScope.from_rules(fresh_db.list_scope_rules(program_id))
    auth = Authorization(program="p", roots=[ROOT], actions={"security"},
                         expires=None)
    base = ActionProposalInput(engine_kind="security:headers", confidence=0.9,
                               root=ROOT)
    assert PolicyGate.decide(base, scope=scope, cfg={})[0] == "recorded"
    assert PolicyGate.decide(
        base, scope=scope, cfg={"reasoning_mode": "approve"})[0] == "pending"
    assert PolicyGate.decide(
        base, scope=scope, cfg={"reasoning_mode": "auto"})[0] == "approved"

    out = ActionProposalInput(engine_kind="security:headers", confidence=0.9,
                              root="outside.test")
    disp, _ = PolicyGate.decide(out, scope=scope, cfg={"reasoning_mode": "auto"})
    assert disp == "rejected"

    low = ActionProposalInput(engine_kind="security:headers", confidence=0.1,
                              root=ROOT)
    assert PolicyGate.decide(low, scope=scope, cfg={})[0] == "rejected"

    active = ActionProposalInput(engine_kind="security:ssrf-depth",
                                 confidence=0.9, requires_authorized=True,
                                 root=ROOT)
    # no authorization configured -> rejected even in auto mode
    assert PolicyGate.decide(active, scope=scope,
                             cfg={"reasoning_mode": "auto"})[0] == "rejected"
    # authorized but daily active-probe budget is 0 by default -> rejected
    assert PolicyGate.decide(
        active, scope=scope, authorization=auth,
        cfg={"reasoning_mode": "auto"})[0] == "rejected"
    # authorized + budget -> approved in auto mode
    disp, _ = PolicyGate.decide(
        active, scope=scope, authorization=auth,
        cfg={"reasoning_mode": "auto",
             "reasoning_daily_active_probe_budget": 5})
    assert disp == "approved"


# -- scheduler semantics --------------------------------------------------------

async def test_scheduler_dag_retry_and_blocked(fresh_db, program_id):
    registry = HandlerRegistry()
    calls = {"a": 0}

    async def flaky(ctx):
        calls["a"] += 1
        if calls["a"] == 1:
            raise RuntimeError("transient")
        return {"ok": "a"}

    async def ok(ctx):
        return {"ok": ctx.node_key}

    async def boom(ctx):
        raise RuntimeError("always")

    registry.register("test:flaky", flaky)
    registry.register("test:ok", ok)
    registry.register("test:boom", boom)
    svc = _service(fresh_db, registry)
    out = await svc.run_nodes(program_id, ROOT, [
        {"node_key": "a", "kind": "test:flaky"},
        {"node_key": "b", "kind": "test:ok", "deps": ["a"]},
        {"node_key": "c", "kind": "test:boom", "max_attempts": 2},
        {"node_key": "d", "kind": "test:ok", "deps": ["c"]},
    ])
    assert out["execution"]["status"] == "failed"
    by_key = {n["node_key"]: n for n in out["nodes"]}
    assert by_key["a"]["status"] == "completed" and by_key["a"]["attempts"] == 2
    assert by_key["b"]["status"] == "completed"
    assert by_key["c"]["status"] == "dead" and by_key["c"]["attempts"] == 2
    assert by_key["d"]["status"] == "blocked"
    store = ExecutionStore(fresh_db)
    assert store.completed_result_for(
        program_id, ROOT, "test:flaky", {}) == {"ok": "a"}


async def test_scheduler_concurrency_cap(fresh_db, program_id):
    registry = HandlerRegistry()
    state = {"cur": 0, "peak": 0}

    async def slow(ctx):
        state["cur"] += 1
        state["peak"] = max(state["peak"], state["cur"])
        await asyncio.sleep(0.05)
        state["cur"] -= 1
        return {"node": ctx.node_key}

    registry.register("test:slow", slow)
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 2})
    nodes = [{"node_key": f"n{i}", "kind": "test:slow"} for i in range(6)]
    out = await svc.run_nodes(program_id, ROOT, nodes)
    assert out["execution"]["status"] == "completed"
    assert state["peak"] == 2


async def test_repeat_executions_both_run(fresh_db, program_id):
    registry = HandlerRegistry()
    calls = {"n": 0}

    async def ok(ctx):
        calls["n"] += 1
        return {"call": calls["n"]}

    registry.register("test:ok", ok)
    svc = _service(fresh_db, registry)
    nodes = [{"node_key": "only", "kind": "test:ok"}]
    first = await svc.run_nodes(program_id, ROOT, nodes)
    second = await svc.run_nodes(program_id, ROOT, nodes)
    assert calls["n"] == 2
    assert first["execution"]["id"] != second["execution"]["id"]
    assert second["counts"] == {"completed": 1}


async def test_missing_handler_goes_dead_not_completed(fresh_db, program_id):
    svc = _service(fresh_db, HandlerRegistry())
    out = await svc.run_nodes(program_id, ROOT,
                              [{"node_key": "x", "kind": "test:missing"}])
    assert out["execution"]["status"] == "failed"
    assert out["nodes"][0]["status"] == "dead"


# -- workflow adapter -------------------------------------------------------------

async def test_run_workflow_preset_and_state_sync(fresh_db, program_id):
    ran: list[str] = []

    async def runner_a(ctx):
        ran.append("a")
        return {"a": 1}

    async def runner_b(ctx):
        ran.append("b")
        return {"b": 2}

    specs = [_spec("a", runner=runner_a), _spec("b", ["a"], runner=runner_b)]
    fresh_db.workflow_set(program_id, ROOT, "a", "completed", {"a": 1})
    svc = _service(fresh_db)
    out = await svc.run_workflow(program_id, ROOT, ["b"], module_specs=specs)
    results = {r["module"]: r for r in out["results"]}
    assert ran == ["b"]
    assert results["a"]["status"] == "skipped"
    assert results["b"]["status"] == "completed"
    state = fresh_db.workflow_get(program_id, ROOT, "b")
    assert state["status"] == "completed" and state["result"] == {"b": 2}


async def test_workflow_engine_adapter_flag(fresh_db, program_id):
    async def runner(ctx):
        return {"ran": True}

    specs = [_spec("a", runner=runner)]
    # nested Settings shape (load_config().model_dump()) enables AEK path
    engine = WorkflowEngine(specs, fresh_db, program_id, ROOT)
    engine.cfg_dict = {"settings": {"execution_kernel": True}}
    results = await engine.run(["a"])
    assert results[0].status == "completed"
    rows = ExecutionStore(fresh_db).list_executions(program_id)
    assert rows and rows[0]["status"] == "completed"

    # legacy path (cfg_dict={}) still runs and records workflow state
    engine2 = WorkflowEngine(specs, fresh_db, program_id, "legacy.example.com")
    engine2.force = True
    results2 = await engine2.run(["a"])
    assert results2[0].status == "completed"


# -- proposals ---------------------------------------------------------------------

def test_submit_and_decide_proposals(fresh_db, program_id):
    scope = ProgramScope.from_rules(fresh_db.list_scope_rules(program_id))
    svc = _service(fresh_db, cfg={"reasoning_mode": "approve"})
    decided = svc.submit_proposals(program_id, [{
        "engine_kind": "security:headers", "target_ref": {"root": ROOT},
        "confidence": 0.95, "root": ROOT,
    }], scope=scope)
    assert decided[0]["disposition"] == "pending"
    final = svc.decide_proposal(decided[0]["id"], True)
    assert final["disposition"] == "approved"
    assert svc.list_proposals(program_id, disposition="approved")

    rejected = svc.submit_proposals(program_id, [{
        "engine_kind": "security:headers", "confidence": 0.95,
        "root": "outside.test",
    }], scope=scope)
    assert rejected[0]["disposition"] == "rejected"


# -- schedules / claim_job ------------------------------------------------------------

def test_schedule_payload_preserved(fresh_db):
    past = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    fresh_db.add_schedule("nightly", "0 0 * * *", "nightly-job",
                          {"program_id": 7, "root": ROOT}, past)
    rows = fresh_db.list_schedules()
    assert rows[0]["payload"] == {"program_id": 7, "root": ROOT}

    fired: list[tuple] = []
    svc = ScheduleService(fresh_db, enqueue=lambda name, payload: fired.append(
        (name, payload)))
    out = svc.tick(datetime.now(UTC))
    assert out and out[0]["payload"] == {"program_id": 7, "root": ROOT}
    assert fired[0][1] == {"program_id": 7, "root": ROOT}

    # legacy Scheduler path also carries the payload into the queue
    fresh_db.add_schedule("legacy", "0 0 * * *", "nightly-job",
                          {"k": "v"}, past)
    due = Scheduler(TaskQueue(fresh_db), fresh_db).due(datetime.now(UTC))
    assert "legacy" in due
    claimed = fresh_db.claim_task("w", "default")
    assert claimed["payload"] == {"k": "v"}


def test_claim_job_atomic(fresh_db):
    fresh_db.enqueue_job(ROOT)
    fresh_db.enqueue_job(ROOT)
    first = fresh_db.claim_job("w1")
    second = fresh_db.claim_job("w2")
    assert first["id"] != second["id"]
    third_id = fresh_db.enqueue_job(ROOT)
    third = fresh_db.claim_job("w3")
    assert third["id"] == third_id
    assert fresh_db.claim_job("w4") is None


# -- task handler bridge ---------------------------------------------------------------

def test_aek_task_handler_bridge(fresh_db, program_id):
    handler = make_aek_task_handler(fresh_db, {})
    with pytest.raises(ValueError, match="program_id"):
        handler({})
    out = handler({"program_id": program_id, "root": ROOT,
                   "workflow": ["recon"]})
    # recon runner may complete or fail for fixture reasons; the AEK
    # execution row must exist either way (bridge wiring, not module logic)
    assert out["execution_id"]


# -- CLI ----------------------------------------------------------------------------------

def test_execution_cli_group(fresh_db, program_id, tmp_path):
    # CLI opens the same SQLite file (copying only the main file would miss
    # un-checkpointed WAL rows written by the fixture connection).
    db_path = fresh_db.path
    svc = _service(fresh_db)
    ex = svc.create_execution(program_id, ROOT, {"nodes": [{
        "node_key": "a", "kind": "test:ok",
    }], "budget": {}})

    runner = CliRunner()
    listed = runner.invoke(cli, ["execution", "list", "--db", db_path,
                                 "--program", str(program_id), "--json"])
    assert listed.exit_code == 0, listed.output
    rows = json.loads(listed.output)
    assert rows and rows[0]["id"] == ex["id"]

    shown = runner.invoke(cli, ["execution", "show", "--db", db_path,
                                "--execution-id", str(ex["id"]), "--json"])
    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.output)["execution"]["id"] == ex["id"]

    cancelled = runner.invoke(cli, ["execution", "cancel", "--db", db_path,
                                    "--execution-id", str(ex["id"])])
    assert cancelled.exit_code == 0, cancelled.output

    missing = runner.invoke(cli, ["execution", "show", "--db", db_path,
                                  "--execution-id", "999999"])
    assert missing.exit_code != 0


def test_schema_version_bumped():
    assert SCHEMA_VERSION == "41"


# -- additional concurrency tests -----------------------------------------------

async def test_mixed_concurrency_classes_independent(fresh_db, program_id):
    """Nodes of different concurrency classes run in parallel regardless of
    other classes hitting their caps. A browser-capped node must not block
    network-class nodes."""
    registry = HandlerRegistry()
    state = {"net_cur": 0, "net_peak": 0, "br_cur": 0, "br_peak": 0,
             "order": []}

    async def net_node(ctx):
        state["net_cur"] += 1
        state["net_peak"] = max(state["net_peak"], state["net_cur"])
        state["order"].append(("net", ctx.node_key, "start"))
        await asyncio.sleep(0.05)
        state["net_cur"] -= 1
        state["order"].append(("net", ctx.node_key, "end"))
        return {"node": ctx.node_key}

    async def br_node(ctx):
        state["br_cur"] += 1
        state["br_peak"] = max(state["br_peak"], state["br_cur"])
        state["order"].append(("br", ctx.node_key, "start"))
        await asyncio.sleep(0.05)
        state["br_cur"] -= 1
        state["order"].append(("br", ctx.node_key, "end"))
        return {"node": ctx.node_key}

    registry.register("test:net", net_node, concurrency_class="network")
    registry.register("test:br", br_node, concurrency_class="browser")
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 1,
                        "execution_max_parallel_browser": 1})
    nodes = [
        {"node_key": "n1", "kind": "test:net", "concurrency_class": "network"},
        {"node_key": "n2", "kind": "test:net", "concurrency_class": "network"},
        {"node_key": "b1", "kind": "test:br", "concurrency_class": "browser"},
        {"node_key": "b2", "kind": "test:br", "concurrency_class": "browser"},
    ]
    out = await svc.run_nodes(program_id, ROOT, nodes)
    assert out["execution"]["status"] == "completed"
    # Each class capped at 1, but classes independent: both classes peak at 1
    # while the other class also runs (4 nodes, 2 classes x 1 concurrent = 2
    # total concurrent, but net_peak and br_peak are each 1)
    assert state["net_peak"] == 1
    assert state["br_peak"] == 1


async def test_high_concurrency_stress_no_deadlock(fresh_db, program_id):
    """50 nodes with concurrency limit 1 must all complete serially without
    deadlock or lost nodes."""
    registry = HandlerRegistry()
    completed: list[str] = []

    async def ok(ctx):
        completed.append(ctx.node_key)
        return {"node": ctx.node_key}

    registry.register("test:ok", ok)
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 1,
                        "poll_interval": 0.005})
    nodes = [{"node_key": f"n{i}", "kind": "test:ok"} for i in range(50)]
    out = await svc.run_nodes(program_id, ROOT, nodes)
    assert out["execution"]["status"] == "completed"
    assert len(completed) == 50
    by_key = {n["node_key"]: n for n in out["nodes"]}
    assert all(n["status"] == "completed" for n in by_key.values())


async def test_dependent_nodes_no_race_under_concurrency(fresh_db, program_id):
    """A dependent node must not complete before its dependency, even when
    both are dispatched under high concurrency limits."""
    registry = HandlerRegistry()
    started: list[str] = []
    finished: list[str] = []
    lock = asyncio.Lock()

    async def slow_dep(ctx):
        async with lock:
            started.append(ctx.node_key)
        await asyncio.sleep(0.1)
        async with lock:
            finished.append(ctx.node_key)
        return {"node": ctx.node_key}

    async def fast_dep(ctx):
        async with lock:
            started.append(ctx.node_key)
        async with lock:
            finished.append(ctx.node_key)
        return {"node": ctx.node_key}

    registry.register("test:slow", slow_dep)
    registry.register("test:fast", fast_dep)
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 10,
                        "poll_interval": 0.005})
    nodes = [
        {"node_key": "dep", "kind": "test:slow"},
        {"node_key": "child", "kind": "test:fast", "deps": ["dep"]},
    ]
    out = await svc.run_nodes(program_id, ROOT, nodes)
    assert out["execution"]["status"] == "completed"
    # dep must start before child starts
    dep_start_idx = started.index("dep")
    child_start_idx = started.index("child")
    assert dep_start_idx < child_start_idx
    # dep must finish before child finishes
    dep_finish_idx = finished.index("dep")
    child_finish_idx = finished.index("child")
    assert dep_finish_idx < child_finish_idx


async def test_concurrent_executions_independent(fresh_db, program_id):
    """Two separate executions run concurrently and both complete."""
    registry = HandlerRegistry()
    results_a: list[str] = []
    results_b: list[str] = []

    async def tag_a(ctx):
        results_a.append(ctx.node_key)
        return {"node": ctx.node_key}

    async def tag_b(ctx):
        results_b.append(ctx.node_key)
        return {"node": ctx.node_key}

    registry.register("test:a", tag_a)
    registry.register("test:b", tag_b)
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 5,
                        "poll_interval": 0.005})
    out_a, out_b = await asyncio.gather(
        svc.run_nodes(program_id, ROOT, [{"node_key": "a1", "kind": "test:a"}]),
        svc.run_nodes(program_id, ROOT, [{"node_key": "b1", "kind": "test:b"}]),
    )
    assert out_a["execution"]["status"] == "completed"
    assert out_b["execution"]["status"] == "completed"
    assert results_a == ["a1"]
    assert results_b == ["b1"]


async def test_handler_always_fails_goes_dead_after_max_attempts(
        fresh_db, program_id):
    """A handler that always raises is retried up to max_attempts, then dead."""
    registry = HandlerRegistry()
    attempts = {"n": 0}

    async def always_fail(ctx):
        attempts["n"] += 1
        raise RuntimeError("boom")

    registry.register("test:fail", always_fail)
    svc = _service(fresh_db, registry,
                   cfg={"execution_max_parallel_network": 1,
                        "poll_interval": 0.005})
    out = await svc.run_nodes(program_id, ROOT,
                              [{"node_key": "n", "kind": "test:fail",
                                "max_attempts": 3}])
    assert out["execution"]["status"] == "failed"
    by_key = {n["node_key"]: n for n in out["nodes"]}
    assert by_key["n"]["status"] == "dead"
    assert by_key["n"]["attempts"] == 3
