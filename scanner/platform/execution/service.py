"""AEK ExecutionService: the single entry point for compiled executions."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, cast

from ...core.execution_store import ExecutionStore
from .bootstrap import OPT_IN_SECURITY_MODULES, register_workflow_modules
from .compiler import compile_generic_plan, compile_security_plan, compile_workflow_plan
from .policy import ActionProposalInput, PolicyGate
from .registry import HandlerRegistry, NodeContext
from .scheduler import ExecutionScheduler


def _flat_settings(cfg: dict | None) -> dict:
    cfg = cfg or {}
    nested = cfg.get("settings") if isinstance(cfg.get("settings"), dict) else None
    return dict(nested) if nested else dict(cfg)


class ExecutionService:
    def __init__(self, db, *, registry: HandlerRegistry | None = None,
                 cfg_dict: dict | None = None, scope=None, audit=None,
                 metrics=None, fpdb=None, output_dir: str | None = None,
                 on_event: Callable[[dict], None] | None = None,
                 scheduler_kwargs: dict | None = None):
        self.db = db
        self.store = ExecutionStore(db)
        self.registry = registry or HandlerRegistry()
        self.cfg_dict = cfg_dict or {}
        self.settings = _flat_settings(self.cfg_dict)
        self.scope = scope
        self.audit = audit
        self.metrics = metrics
        self.fpdb = fpdb
        self.output_dir = output_dir
        self.on_event = on_event
        self._scheduler_kwargs = scheduler_kwargs or {}
        self._scheduler: ExecutionScheduler | None = None
        self._exec_cache: dict[int, dict] = {}

    # -- context / scheduler -------------------------------------------------
    def make_context(self, node: dict, attempt: int) -> NodeContext:
        return NodeContext(
            db=self.db, program_id=self._program_id_for(node),
            root=self._root_for(node), cfg_dict=self.cfg_dict, scope=self.scope,
            audit=self.audit, metrics=self.metrics, fpdb=self.fpdb,
            output_dir=self.output_dir, input_ref=node.get("input_ref") or {},
            execution_id=node.get("execution_id"),
            node_key=node.get("node_key", ""), kind=node.get("kind", ""),
            attempt=int(attempt or 1),
            force=bool((node.get("input_ref") or {}).get("force", False)),
            checks=list((node.get("input_ref") or {}).get("checks") or []))

    # program/root are resolved from the execution row via the store cache
    def _program_id_for(self, node: dict) -> int:
        ex = self._execution_for(node)
        return int(ex["program_id"]) if ex else 0

    def _root_for(self, node: dict) -> str:
        ex = self._execution_for(node)
        return ex["root"] if ex else ""

    def _execution_for(self, node: dict) -> dict | None:
        eid = node.get("execution_id")
        if eid is None:
            return None
        if int(eid) not in self._exec_cache:
            ex = self.store.get_execution(int(eid))
            if ex:
                self._exec_cache[int(eid)] = ex
        return self._exec_cache.get(int(eid))

    def scheduler(self) -> ExecutionScheduler:
        if self._scheduler is None:
            limits = {
                "network": int(self.settings.get("execution_max_parallel_network", 32) or 32),
                "browser": int(self.settings.get("execution_max_parallel_browser", 2) or 2),
                "cpu": int(self.settings.get("execution_max_parallel_cpu", 4) or 4),
                "io": 16,
            }
            kwargs = {"limits": limits, "on_event": self.on_event,
                      "lease_seconds": int(self.settings.get("execution_lease_seconds", 120) or 120)}
            kwargs.update(self._scheduler_kwargs)
            self._scheduler = ExecutionScheduler(
                self.store, self.registry, self.make_context, **cast(Any, kwargs))
        return self._scheduler

    # -- creation / running ----------------------------------------------------
    def create_execution(self, program_id: int, root: str, plan: dict, *,
                         trigger: str = "manual",
                         parent_execution_id: int | None = None,
                         config_snapshot: dict | None = None) -> dict:
        budget = dict(plan.get("budget") or {})
        ex = self.store.create_execution(
            int(program_id), root, trigger=trigger,
            config_snapshot=config_snapshot if config_snapshot is not None else self.cfg_dict,
            budget=budget, parent_execution_id=parent_execution_id)
        for node in plan.get("nodes") or []:
            self.store.add_node(
                ex["id"], node_key=node["node_key"], kind=node["kind"],
                deps=node.get("deps") or [], input_ref=node.get("input_ref") or {},
                requires_authorized=bool(node.get("requires_authorized", False)),
                concurrency_class=node.get("concurrency_class") or "network",
                timeout_s=int(node.get("timeout_s") or 600),
                max_attempts=int(node.get("max_attempts") or 3),
                status=node.get("preset_status") or "pending",
                result=node.get("preset_result"),
                error=node.get("preset_error"))
        return ex

    async def run_plan(self, program_id: int, root: str, plan: dict, *,
                       trigger: str = "manual",
                       parent_execution_id: int | None = None) -> dict:
        ex = self.create_execution(program_id, root, plan, trigger=trigger,
                                   parent_execution_id=parent_execution_id)
        return await self.run_execution(ex["id"])

    async def run_execution(self, execution_id: int) -> dict:
        result = await self.scheduler().run(int(execution_id))
        self._sync_canonical_graph(int(execution_id))
        return result

    def _sync_canonical_graph(self, execution_id: int) -> None:
        """Project legacy stores touched by this execution into the graph.

        Best-effort: graph sync must never fail an otherwise completed
        execution (the CLI ``graph sync`` command can re-run it).
        """
        setting = self.settings.get("canonical_graph_sync", True)
        if setting is False or (isinstance(setting, str)
                                and setting.strip().lower() in ("false", "0", "no", "off")):
            return
        try:
            ex = self.store.get_execution(int(execution_id))
            if not ex:
                return
            from ...core.canonical_graph_store import CanonicalGraphStore

            CanonicalGraphStore(self.db).sync_program(int(ex["program_id"]))
        except Exception:
            pass

    def cancel(self, execution_id: int) -> None:
        self.store.cancel_execution(int(execution_id))
        if self._scheduler is not None:
            self._scheduler.request_cancel(int(execution_id))

    def status(self, execution_id: int) -> dict:
        return self.store.execution_status(int(execution_id))

    def list_executions(self, program_id: int, *, limit: int = 50, offset: int = 0) -> list[dict]:
        return self.store.list_executions(int(program_id), limit=limit, offset=offset)

    # -- workflow adapter ---------------------------------------------------------
    def _ensure_workflow_handlers(self, specs) -> None:
        register_workflow_modules(self.registry, specs)

    async def run_workflow(self, program_id: int, root: str, selected: list[str],
                           *, force: bool = False, strict: bool = False,
                           trigger: str = "manual", module_specs=None,
                           checks: list[str] | None = None) -> dict:
        """Run workflow modules through AEK; return legacy-shaped results."""
        if module_specs is None:
            from ...workflow.workflows import MODULES

            module_specs = MODULES
        specs = list(module_specs)
        self._ensure_workflow_handlers(specs)
        completed: dict[str, dict] = {}
        if not force and hasattr(self.db, "workflow_get"):
            for spec in specs:
                state = self.db.workflow_get(int(program_id), root, spec.name)
                if state and state.get("status") == "completed":
                    completed[spec.name] = state.get("result") or {}
        plan = compile_workflow_plan(specs, list(selected), completed=completed,
                                     force=force, strict=strict)
        for node in plan["nodes"]:
            node["input_ref"] = {"force": bool(force), "checks": list(checks or [])}
        ex = self.create_execution(int(program_id), root, plan, trigger=trigger)
        status = await self.run_execution(ex["id"])
        results = []
        for node in status["nodes"]:
            preset = node["status"] == "completed" and node["attempts"] == 0
            if preset:
                mapped = "skipped"
            elif node["status"] == "completed":
                mapped = "completed"
            elif node["status"] == "blocked":
                mapped = "blocked"
            elif node["status"] == "cancelled":
                mapped = "cancelled"
            else:
                mapped = "failed"
            results.append({"module": node["node_key"], "status": mapped,
                            "result": node.get("result") or {},
                            "error": node.get("error")})
        # keep legacy workflow state in sync for adapters/readers
        if hasattr(self.db, "workflow_set"):
            for r in results:
                if r["status"] == "completed":
                    self.db.workflow_set(int(program_id), root, r["module"],
                                         "completed", r["result"])
                elif r["status"] == "failed":
                    self.db.workflow_set(int(program_id), root, r["module"],
                                         "failed", {"error": r["error"]})
        return {"execution_id": ex["id"], "status": status["execution"]["status"]
                if status.get("execution") else "unknown",
                "results": results, "counts": status["counts"]}

    # -- security adapter -----------------------------------------------------------
    async def run_security(self, program_id: int, root: str, check_names: list[str],
                           *, engine=None, force: bool = False,
                           trigger: str = "manual") -> dict:
        if engine is None:
            from ...security.engine import SecurityEngine

            engine = SecurityEngine(self.db, int(program_id), root)
        from .bootstrap import register_security_modules

        register_security_modules(self.registry, engine)
        plan = compile_security_plan(list(check_names),
                                     opt_in_modules=OPT_IN_SECURITY_MODULES,
                                     force=force)
        ex = self.create_execution(int(program_id), root, plan, trigger=trigger)
        status = await self.run_execution(ex["id"])
        return {"execution_id": ex["id"],
                "status": status["execution"]["status"] if status.get("execution") else "unknown",
                "results": [n.get("result") or {} for n in status["nodes"]],
                "counts": status["counts"]}

    # -- generic / planner nodes ------------------------------------------------------
    async def run_nodes(self, program_id: int, root: str, nodes: list[dict],
                        *, trigger: str = "manual",
                        parent_execution_id: int | None = None) -> dict:
        plan = compile_generic_plan(nodes)
        return await self.run_plan(int(program_id), root, plan, trigger=trigger,
                                   parent_execution_id=parent_execution_id)

    # -- reasoning proposals -------------------------------------------------------------
    def submit_proposals(self, program_id: int, proposals: list, *,
                         root: str = "", scope=None, authorization=None,
                         program_extra: dict | None = None,
                         execution_id: int | None = None) -> list[dict]:
        """Gate + record proposals. Never executes anything by itself."""
        out = []
        scope_obj = scope if scope is not None else self.scope
        for item in proposals:
            if isinstance(item, dict):
                inp = ActionProposalInput(
                    engine_kind=item.get("engine_kind", ""),
                    target_ref=item.get("target_ref") or {},
                    confidence=float(item.get("confidence") or 0.0),
                    hypothesis_id=item.get("hypothesis_id"),
                    est_cost=item.get("est_cost") or {},
                    requires_authorized=bool(item.get("requires_authorized", False)),
                    root=item.get("root") or root)
            else:
                inp = item
            disposition, reason = PolicyGate.decide(
                inp, scope=scope_obj, authorization=authorization,
                cfg=self.cfg_dict, program_extra=program_extra, root=root)
            row = self.store.record_proposal(
                int(program_id), engine_kind=inp.engine_kind,
                target_ref=inp.target_ref, confidence=inp.confidence,
                hypothesis_id=inp.hypothesis_id, est_cost=inp.est_cost,
                requires_authorized=inp.requires_authorized,
                execution_id=execution_id)
            decided = self.store.decide_proposal(
                row["id"], disposition, reason=reason, decided_by="policy-gate")
            out.append(decided or row)
        return out

    def list_proposals(self, program_id: int, *, disposition: str | None = None,
                       limit: int = 50, offset: int = 0) -> list[dict]:
        return self.store.list_proposals(int(program_id), disposition=disposition,
                                         limit=limit, offset=offset)

    def decide_proposal(self, proposal_id: int, approve: bool, *,
                        decided_by: str = "operator", reason: str = "") -> dict | None:
        disposition = "approved" if approve else "rejected"
        return self.store.decide_proposal(
            int(proposal_id), disposition,
            reason=reason or ("operator approved" if approve else "operator rejected"),
            decided_by=decided_by)
