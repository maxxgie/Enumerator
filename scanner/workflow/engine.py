"""Modular workflow engine.

Modules are independently executable, persist their state in the central
database, and may consume data produced by earlier modules. A module is
skipped when its state is ``completed`` and ``force`` is false. Missing
dependencies are executed automatically unless ``strict`` is set.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from ..core.db import Database
from ..core.scope import Scope


@dataclass
class WorkflowContext:
    db: Database
    program_id: int
    root: str
    cfg_dict: dict
    scope: Scope | None
    audit: object
    metrics: object
    fpdb: object
    output_dir: str | None = None
    force: bool = False
    checks: list[str] = field(default_factory=list)
    strict: bool = False


@dataclass
class ModuleResult:
    module: str
    status: str
    result: dict
    error: str | None = None


@dataclass
class ModuleSpec:
    name: str
    description: str
    dependencies: list[str]
    runner: Callable[[WorkflowContext], Awaitable[dict]]


class WorkflowEngine:
    def __init__(self, modules: list[ModuleSpec], db: Database,
                 program_id: int, root: str):
        self.modules = {m.name: m for m in modules}
        self.db = db
        self.program_id = program_id
        self.root = root
        self.cfg_dict: dict = {}
        self.scope = None
        self.audit = None
        self.metrics = None
        self.fpdb = None
        self.output_dir: str | None = None
        self.force = False
        self.checks: list[str] = []
        self.strict = False

    def status(self) -> list[dict]:
        rows = self.db.workflow_list(self.program_id, self.root)
        return [{"module": r["module"], "status": r["status"],
                 "result": r.get("result", {}),
                 "updated_at": r.get("updated_at")} for r in rows]

    def _order(self, selected: list[str]) -> list[str]:
        ordered: list[str] = []
        visiting: set[str] = set()

        def visit(name: str) -> None:
            if name in ordered:
                return
            if name in visiting:
                raise ValueError(f"dependency cycle at {name}")
            visiting.add(name)
            spec = self.modules.get(name)
            if spec is None:
                raise ValueError(f"unknown module: {name}")
            for dep in spec.dependencies:
                visit(dep)
            visiting.remove(name)
            ordered.append(name)

        for name in selected:
            visit(name)
        return ordered

    async def run(self, selected: list[str]) -> list[ModuleResult]:
        self.db.ensure_program_active(self.program_id)
        # AEK path (opt-in via cfg execution_kernel=True, which Settings
        # defaults to; direct-construction callers with cfg_dict={} keep the
        # legacy sequential semantics below byte-for-byte).
        _cfg = self.cfg_dict if isinstance(self.cfg_dict, dict) else {}
        _settings = _cfg.get("settings") if isinstance(_cfg.get("settings"), dict) else _cfg
        if not isinstance(_settings, dict):
            _settings = {}
        if _settings.get("execution_kernel") is True:
            from ..platform.execution.service import ExecutionService

            service = ExecutionService(
                self.db, cfg_dict=self.cfg_dict, scope=self.scope,
                audit=self.audit, metrics=self.metrics, fpdb=self.fpdb,
                output_dir=self.output_dir)
            out = await service.run_workflow(
                self.program_id, self.root, list(selected), force=self.force,
                strict=self.strict, module_specs=list(self.modules.values()),
                checks=list(getattr(self, "checks", []) or []))
            return [ModuleResult(r["module"], r["status"], r["result"] or {},
                                 r.get("error")) for r in out["results"]]
        results: list[ModuleResult] = []
        for name in self._order(selected):
            spec = self.modules[name]
            state = self.db.workflow_get(self.program_id, self.root, name)
            if state and state.get("status") == "completed" and not self.force:
                results.append(ModuleResult(name, "skipped", state.get("result", {})))
                continue
            missing = [d for d in spec.dependencies
                       if (self.db.workflow_get(self.program_id, self.root, d) or {})
                       .get("status") != "completed"]
            # Dependencies are ordered before this module by _order().
            if missing and not self.force:
                if self.strict:
                    results.append(ModuleResult(name, "blocked", {},
                                                "missing dependencies: " + ", ".join(missing)))
                    continue
                await self.run(missing)
                still_missing = [d for d in spec.dependencies
                                 if (self.db.workflow_get(self.program_id, self.root, d) or {})
                                 .get("status") != "completed"]
                if still_missing:
                    results.append(ModuleResult(name, "blocked", {},
                                                "missing dependencies: " + ", ".join(still_missing)))
                    continue
            self.db.workflow_set(self.program_id, self.root, name, "running", {})
            try:
                result = await spec.runner(self._context())
                self.db.workflow_set(self.program_id, self.root, name,
                                     "completed", result)
                results.append(ModuleResult(name, "completed", result))
            except Exception as exc:
                self.db.workflow_set(self.program_id, self.root, name,
                                     "failed", {"error": str(exc)})
                results.append(ModuleResult(name, "failed", {}, str(exc)))
        return results

    def _context(self) -> WorkflowContext:
        return WorkflowContext(
            db=self.db, program_id=self.program_id, root=self.root,
            cfg_dict=getattr(self, "cfg_dict", {}),
            scope=getattr(self, "scope", None),
            audit=getattr(self, "audit", None),
            metrics=getattr(self, "metrics", None),
            fpdb=getattr(self, "fpdb", None),
            output_dir=getattr(self, "output_dir", None),
            force=self.force, checks=getattr(self, "checks", []),
            strict=self.strict)


def build_engine(db: Database, program_id: int, root: str,
                 cfg_dict: dict, scope, audit, metrics, fpdb,
                 output_dir: str | None = None, force: bool = False,
                 checks: list[str] | None = None,
                 strict: bool = False) -> WorkflowEngine:
    from .workflows import MODULES
    engine = WorkflowEngine(MODULES, db, program_id, root)
    engine.cfg_dict = cfg_dict
    engine.scope = scope
    engine.audit = audit
    engine.metrics = metrics
    engine.fpdb = fpdb
    engine.output_dir = output_dir
    engine.force = force
    engine.checks = checks or []
    engine.strict = strict
    return engine


def module_names() -> list[str]:
    from .workflows import MODULES
    return [m.name for m in MODULES]


def run_modules(db: Database, program_id: int, root: str, modules: list[str],
                cfg_dict: dict, scope, audit, metrics, fpdb,
                output_dir: str | None = None, force: bool = False,
                checks: list[str] | None = None,
                strict: bool = False) -> list[dict]:
    engine = build_engine(db, program_id, root, cfg_dict, scope, audit,
                          metrics, fpdb, output_dir, force, checks, strict)
    results = asyncio.run(engine.run(modules))
    return [{"module": r.module, "status": r.status, "result": r.result,
             "error": r.error} for r in results]