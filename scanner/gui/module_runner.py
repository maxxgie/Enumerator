"""Shared module execution for every GUI surface.

Both frontends dispatch "Run" through this module: the server-rendered
workstation (``scanner/gui/app.py``) and the React bridge
(``scanner/gui_server.py``). A button therefore always executes exactly what the
module's registry entry in ``scanner/gui/workspace.py`` declares — workflow
modules, the crawl pipeline, or report generation — instead of a generic job.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from ..core.audit import AuditLog
from ..core.metrics import Metrics
from ..core.scope import Scope
from ..platform.infra.tasks import TaskQueue
from ..reporting.report import Report
from ..verify.fingerprints import FingerprintDB
from . import workspace


def cfg_dict(cfg: Any) -> dict:
    """Normalise a Config object, a plain dict or None into a settings mapping."""
    if isinstance(cfg, dict):
        return cfg
    dump = getattr(cfg, "model_dump", None)
    if callable(dump):
        return dump() or {}
    return {}


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def default_root(db, program_id: int | None) -> str:
    """First allowed domain of the program, used when no root is supplied."""
    if not program_id:
        return ""
    try:
        rows = db.list_targets(int(program_id), "domain", limit=1)
    except Exception:
        rows = []
    return str(rows[0]["value"]) if rows else ""


def _apply_program_authorization(db, pid: int, data: dict) -> None:
    """Merge a program's stored authorization roots into the run config.

    Authorization roots are persisted as scope rules with ``kind == "authorize"``
    (managed from the GUI Authorization panel). Injecting them into
    ``data["authorization"]["roots"]`` lets the fail-closed authorization gate
    (``scanner.platform.auth.authorization.enforce``) cover active/full runs for
    programs the operator has explicitly authorized, without editing the global
    config file.
    """
    try:
        rules = db.list_scope_rules(pid)
    except Exception:
        return
    roots = [str(r.get("value")).strip() for r in rules
             if str(r.get("kind")) == "authorize" and r.get("value")]
    roots = [r for r in roots if r]
    if not roots:
        return
    auth = dict(data.get("authorization") or {})
    merged = list(dict.fromkeys(list(auth.get("roots") or []) + roots))
    auth["roots"] = merged
    auth.setdefault("program", f"program-{pid}")
    auth.setdefault("actions", ["scan"])
    data["authorization"] = auth


def _scope_roots(db, pid: int) -> list[str]:
    """Distinct in-scope domain roots (allow rules) for a program."""
    roots: list[str] = []
    try:
        rules = db.list_scope_rules(pid)
    except Exception:
        return roots
    for rule in rules:
        if (rule.get("kind") or "allow").lower() != "allow":
            continue
        if (rule.get("target_type") or "domain").lower() not in ("domain", ""):
            continue
        value = str(rule.get("value") or "").strip().lower().rstrip(".")
        value = value.removeprefix("*.")
        if value and value not in roots:
            roots.append(value)
    return roots


def _execute_impl(db, program_id: int, module_id: str, root: str, cfg: Any,
                  mode: str | None = None, all_roots: bool = False,
                  state: Any = None, loop: Any = None,
                  emit: Any = None) -> dict:
    """Run one module synchronously and return its result envelope.

    ``mode`` optionally overrides the reconnaissance mode (passive/active/full)
    for this run; it is ignored by modules that do not use it.

    Raises ``KeyError`` for an unknown module and ``ValueError`` when the module
    has nothing runnable or no target can be resolved.
    """
    spec = workspace.MODULE_BY_ID.get(module_id)
    if spec is None:
        raise KeyError(module_id)
    start = spec.get("start") or {}
    if not start:
        raise ValueError(f"module {module_id!r} has no runnable action")
    data = cfg_dict(cfg)
    if module_id == "recon":
        data["gui_root"] = root
    if mode:
        data["recon_mode"] = mode
    _apply_program_authorization(db, int(program_id), data)
    settings = data.get("settings", {}) or {}
    pid = int(program_id)
    # Run the module once per in-scope domain root (used by the GUI
    # "All Domains" actions so a single click covers every authorized root).
    if all_roots and module_id == "recon":
        roots = _scope_roots(db, pid)
        if not roots:
            raise ValueError("no in-scope domains to scan")
        runs: list[dict] = []
        for one_root in roots:
            try:
                runs.append({"root": one_root, "status": "completed",
                             "result": execute(db, pid, module_id, one_root, cfg,
                                               mode=mode, emit=emit)})
            except Exception as exc:
                runs.append({"root": one_root, "status": "failed",
                             "error": str(exc)})
        return {"program_id": pid, "all_roots": True, "mode": mode,
                "roots": roots, "runs": _jsonable(runs)}
    root = (root or default_root(db, pid)).strip().lower().rstrip(".")
    if not root:
        raise ValueError("target required")
    # Fail fast (and loudly) when an active/full run is not covered by an
    # explicit authorization root. Without this the workflow engine would
    # swallow the AuthorizationError and the job would "complete" with no
    # findings, leaving the operator confused.
    if module_id == "recon" and mode in ("active", "full"):
        from ..platform.auth.authorization import enforce
        enforce(root, data, "scan")
    kind = start.get("kind")
    if kind == "pipeline":
        stages = list(start.get("stages") or ["recon", "intelligence", "security"])
        results: list[dict] = []
        for stage in stages:
            stage_spec = workspace.MODULE_BY_ID.get(stage)
            if not stage_spec or not stage_spec.get("start"):
                results.append({"stage": stage, "status": "skipped",
                                "reason": "not runnable"})
                continue
            try:
                stage_result = execute(db, pid, stage, root, cfg,
                                       emit=emit)
                results.append({"stage": stage, "status": "completed",
                                "result": stage_result})
            except Exception as exc:
                results.append({"stage": stage, "status": "failed",
                                "error": str(exc)})
        try:
            report_result = execute(db, pid, "reports", root, cfg,
                                    emit=emit)
            results.append({"stage": "report", "status": "completed",
                            "result": report_result})
        except Exception as exc:
            results.append({"stage": "report", "status": "failed",
                            "error": str(exc)})
        return {"program_id": pid, "root": root, "stages": _jsonable(results)}
    if kind == "workflow":
        if module_id == "recon":
            from ..engine_ecosystem.recon_pipeline import ReconPipeline
            from ..platform.intel.intelligence_engine import IntelligenceEngine

            try:
                try:
                    from ..gui_server import _broadcast as _gui_broadcast
                except Exception:
                    _gui_broadcast = None

                def _on_recon_event(ev):
                    if emit is not None:
                        try:
                            stage = str(getattr(ev, "type", None)
                                        or getattr(ev, "stage", ""))
                            engine = getattr(ev, "engine", None)
                            event_engine = engine or module_id
                            line = f"recon: {stage}"
                            if engine:
                                line += f" ({engine})"
                            emit("status", {"_engine_id": event_engine,
                                            "status": "running",
                                            "stage": stage,
                                            "engine": engine})
                            emit("log", {"_engine_id": event_engine,
                                        "stream": "stdout", "line": line})
                        except Exception:
                            pass
                    if _gui_broadcast is None:
                        return
                    payload = {"type": "recon_progress", "data": {
                        "stage": getattr(ev, "type", None) or getattr(ev, "stage", ""),
                        "task": getattr(ev, "task_id", None),
                        "engine": getattr(ev, "engine", None),
                    }}
                    try:
                        if loop is not None:
                            import asyncio as _asyncio
                            _asyncio.run_coroutine_threadsafe(
                                _gui_broadcast(payload), loop)
                        else:
                            try:
                                import asyncio as _asyncio
                                _asyncio.get_event_loop().create_task(
                                    _gui_broadcast(payload))
                            except Exception:
                                pass
                    except Exception:
                        pass

                pipeline = ReconPipeline(db, pid, data, on_event=_on_recon_event)
                if state is not None:
                    state["current_pipeline"] = pipeline
                try:
                    pipeline_result = asyncio.run(
                        pipeline.run([root], data.get("recon_mode", "passive")))
                finally:
                    if state is not None:
                        state.pop("current_pipeline", None)
                if emit is not None:
                    try:
                        for summary in pipeline_result.engines:
                            emit("status", {
                                "_engine_id": summary.engine_id,
                                "status": summary.status,
                                "count": summary.count,
                                "errors": list(summary.errors or []),
                            })
                            emit("log", {
                                "_engine_id": summary.engine_id,
                                "stream": "stdout",
                                "line": f"{summary.engine_id}: {summary.status} ({summary.count})",
                            })
                        for err in pipeline_result.errors:
                            emit("log", {"_engine_id": module_id,
                                        "stream": "stderr",
                                        "line": str(err)})
                    except Exception:
                        pass
                intel = IntelligenceEngine(db, pid)
                targets = [
                    t for t in db.list_targets(pid)
                    if t.get("type") == "subdomain"
                ]
                for target in targets:
                    value = str(target.get("value") or "")
                    intel.normalizer.normalize_dns_discovery(
                        value,
                        [{"subdomain": value, "confidence": 80}],
                        source="recon",
                    )
                result = pipeline_result.to_dict(root)
                return {
                    "program_id": pid,
                    "root": root,
                    "modules": [{
                        "module": "recon",
                        "status": "completed",
                        "result": result,
                    }],
                }
            except Exception as exc:
                return {
                    "program_id": pid,
                    "root": root,
                    "modules": [{
                        "module": "recon",
                        "status": "failed",
                        "result": {},
                        "error": str(exc),
                    }],
                }
        from ..workflow.engine import run_modules
        scope = Scope.from_config(data)
        fpdb = FingerprintDB.from_config(data)
        audit_log = AuditLog(settings.get("audit_log", "reports/audit.jsonl"))
        modules = list(start.get("modules") or [])
        if not modules:
            from ..workflow.engine import module_names
            modules = module_names()
        # Decide whether to force a re-run. ``force=True`` makes the whole
        # module chain re-execute, including expensive dependencies (e.g. a
        # "Run Web" click re-running the full recon scan). When the requested
        # module's dependencies already have completed data, run without force
        # so those completed dependencies are reused (skipped) and only the
        # selected module runs.
        force = True
        try:
            from ..workflow.workflows import MODULES
            specs = {m.name: m for m in MODULES}
            requested = [m for m in modules if m in specs]
            deps = {d for m in requested for d in specs[m].dependencies}
            if deps and all(
                (db.workflow_get(pid, root, d) or {}).get("status") == "completed"
                for d in deps
            ):
                force = False
        except Exception:
            force = True
        results = run_modules(db, pid, root, modules, data, scope, audit_log,
                              Metrics(), fpdb, force=force,
                              checks=list(start.get("checks") or []))
        return {"program_id": pid, "root": root, "modules": _jsonable(results)}
    if kind == "crawler":
        from ..platform.crawler import enqueue_crawl
        from ..platform.crawler.queue import CrawlerTaskWorker
        queued = enqueue_crawl(db, pid, root, data, queue="crawler")
        CrawlerTaskWorker(db, f"gui-crawler-{queued['task_id']}",
                          data).run_once("crawler")
        return {"program_id": pid, "root": root,
                "job_id": queued["job_id"], "task_id": queued["task_id"]}
    if kind == "report":
        findings = db.list_findings(limit=5000, program_id=pid)
        results = [{
            "subdomain": f.get("subdomain"), "status": f.get("status"),
            "matched_service": f.get("service"), "final_target": f.get("target"),
            "confidence": f.get("confidence"), "http_status": f.get("http_status"),
            "risk": {"severity": f.get("severity", "informational")},
            "proof": {"level": "confirmed" if f.get("status") == "vulnerable"
                      else "probable", "score": 0},
            "validation": {},
        } for f in findings]
        report_dir = settings.get("report_dir", "reports")
        saved = Report(report_dir).save([root], results, 0.0)
        # Scope the scan lookup to this program so a generated report is never
        # attached to another program's scan.
        scans = db.list_scans(limit=1, program_id=pid)
        if scans and saved.get("html"):
            try:
                db.record_report(int(scans[0]["id"]), saved["html"], "html")
            except Exception:
                pass
        return {"program_id": pid, "root": root, "report": saved}
    if kind == "dns":
        # DNS collection is not part of the recon workflow; run the dedicated
        # multi-resolver engine so the DNS subtabs actually populate.
        from ..platform.recon.dns_intel import DNSEngine
        engine = DNSEngine(db, pid)
        result = asyncio.run(engine.collect(root))
        return {"program_id": pid, "root": root, "dns": _jsonable(result)}
    # Registry entry with an unknown start kind: run the modules it names, if any.
    if start.get("modules"):
        from ..workflow.engine import run_modules
        scope = Scope.from_config(data)
        fpdb = FingerprintDB.from_config(data)
        audit_log = AuditLog(settings.get("audit_log", "reports/audit.jsonl"))
        # Dependency-aware force: only force re-execution when dependencies
        # are not already completed. Without this, every "Run Web" click
        # re-runs the full recon dependency chain before any data renders.
        force = True
        try:
            from ..workflow.workflows import MODULES
            specs = {m.name: m for m in MODULES}
            requested = [m for m in start["modules"] if m in specs]
            deps = {d for m in requested for d in specs[m].dependencies}
            if deps and all(
                (db.workflow_get(pid, root, d) or {}).get("status") == "completed"
                for d in deps
            ):
                force = False
        except Exception:
            force = True
        results = run_modules(db, pid, root, list(start["modules"]), data, scope,
                              audit_log, Metrics(), fpdb, force=force,
                              checks=list(start.get("checks") or []))
        return {"program_id": pid, "root": root, "modules": _jsonable(results)}
    raise ValueError(f"module {module_id!r} has no runnable action")


def execute(db, program_id: int, module_id: str, root: str, cfg: Any,
            mode: str | None = None, all_roots: bool = False,
            state: Any = None, loop: Any = None, emit: Any = None) -> dict:
    """Run one module and emit status/output events when ``emit`` is set."""
    def _safe(kind: str, data: dict) -> None:
        if emit is None:
            return
        try:
            emit(kind, data)
        except Exception:
            pass

    _safe("status", {"status": "running", "module": module_id,
                     "root": root, "program_id": program_id})
    try:
        result = _execute_impl(db, program_id, module_id, root, cfg, mode,
                               all_roots, state, loop, emit)
    except Exception as exc:
        _safe("log", {"stream": "stderr",
                      "line": f"{module_id}: {type(exc).__name__}: {exc}"})
        _safe("status", {"status": "failed", "module": module_id,
                         "root": root, "error": str(exc)})
        raise
    _safe("log", {"stream": "stdout", "line": f"{module_id}: completed"})
    _safe("status", {"status": "completed", "module": module_id,
                     "root": root})
    return result


def register_scheduler_handlers(scheduler: Any, db: Any, cfg: Any,
                                state: Any = None, loop: Any = None) -> None:
    """Register one BufferedScheduler engine handler per runnable module."""
    from .execution_runtime import make_emit

    for module_id, spec in workspace.MODULE_BY_ID.items():
        if not spec.get("start"):
            continue

        def _make(mid: str):
            async def _handler(deps: Any) -> Any:
                meta = dict(getattr(deps, "metadata", None) or {})
                live = cfg() if callable(cfg) else cfg
                root = str(meta.get("root") or
                           (deps.targets[0] if deps.targets else ""))
                pid = int(deps.program_id or meta.get("program_id") or 0)
                emit = make_emit(deps.event_bus, deps.run_id, deps.engine_id)
                return await asyncio.to_thread(
                    execute, db, pid, mid, root, live,
                    meta.get("mode"), bool(meta.get("all_roots")),
                    state, loop, emit,
                )

            return _handler

        scheduler.register(module_id, _make(module_id))


def submit(db, program_id: int, module_id: str, root: str, cfg: Any,
           mode: str | None = None, all_roots: bool = False) -> int:
    """Queue a module run on the task queue and return its task id.

    Execution is owned by the single GUI worker (``_gui_job_worker``), which
    drains the ``gui`` task queue alongside the job queue. That is what makes
    global pause/cancel and per-task status apply to module runs too. The GUI
    polls the returned id for progress.
    """
    if module_id not in workspace.MODULE_BY_ID:
        raise KeyError(module_id)
    spec = workspace.MODULE_BY_ID[module_id]
    if not spec.get("start"):
        raise ValueError(f"module {module_id!r} has no runnable action")
    pid = int(program_id)
    payload = {"program_id": pid, "root": root, "module": module_id}
    if mode:
        payload["mode"] = mode
    if all_roots:
        payload["all_roots"] = True
    name = f"gui.module.{module_id}"
    return TaskQueue(db).enqueue(name, payload, "gui",
                                 program_id=pid)


def build_handlers(db, cfg: Any, state: Any = None,
                   loop: Any = None, scheduler: Any = None) -> dict:
    """Handler map for the GUI worker: one entry per runnable module.

    ``cfg`` may be a Config/dict or a zero-argument callable returning the
    current Config. The callable form lets the long-lived worker pick up
    settings saved while the server is running (no restart required).
    """
    handlers: dict = {}
    for module_id, spec in workspace.MODULE_BY_ID.items():
        if not spec.get("start"):
            continue
        name = f"gui.module.{module_id}"

        def handler(payload: dict, _mid=module_id, _cfg=cfg, _state=state,
                    _loop=loop, _scheduler=scheduler) -> dict:
            live = _cfg() if callable(_cfg) else _cfg
            pid = int(payload["program_id"])
            root = str(payload.get("root", ""))
            if _scheduler is not None:
                from ..platform.infra.execution_bus import RunRequest
                from .execution_runtime import new_run_id

                run_id = new_run_id(f"module-{_mid}")
                request = RunRequest(
                    engine_id=_mid,
                    targets=[root],
                    run_id=run_id,
                    program_id=pid,
                    metadata={
                        "root": root,
                        "mode": payload.get("mode"),
                        "all_roots": bool(payload.get("all_roots")),
                    },
                )
                if _loop is not None:
                    run_state = asyncio.run_coroutine_threadsafe(
                        _scheduler.run(request), _loop).result()
                else:
                    run_state = asyncio.run(_scheduler.run(request))
                if run_state.status == "failed":
                    raise RuntimeError(
                        run_state.error or f"module {_mid} failed")
                return run_state.result if run_state.result is not None else {}
            return execute(db, pid, _mid, root, live,
                           mode=payload.get("mode"),
                           all_roots=bool(payload.get("all_roots")),
                           state=_state, loop=_loop)

        handlers[name] = handler
    return handlers


def report_path(report: dict | None) -> str:
    """Best-effort human path for a generated report, for status messages."""
    if not report:
        return ""
    for key in ("html", "json", "csv"):
        value = report.get(key)
        if value:
            return str(Path(str(value)))
    return ""