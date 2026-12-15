"""AEK bootstrap: register existing engines as AEK handlers (no rewrites)."""

from __future__ import annotations

import asyncio

from .registry import HandlerRegistry, NodeContext

# Security modules that send active probes (opt-in in the legacy engine).
OPT_IN_SECURITY_MODULES = frozenset({
    "saml-oauth-deep", "race", "smuggling", "websocket", "upload-xss",
    "stored-xss", "ssrf-depth", "dns-deep", "storage-probe",
    "storage-takeover", "deserialization", "oauth-attacks",
    "graphql-schema", "api-testing", "api-bola", "cloud-native",
    "crown-jewel", "asset-graph", "dnssec", "fastflux-dga", "cname-chain",
    "ssti", "prototype-pollution", "mass-assignment", "saml-sso",
    "websocket-security", "dom-xss", "biz-logic", "ssrf-metadata",
    "takeover-verify",
})


def _workflow_handler(spec):
    async def handler(ctx: NodeContext) -> dict:
        return await spec.runner(ctx.workflow_context())

    return handler


def register_workflow_modules(registry: HandlerRegistry, specs) -> HandlerRegistry:
    """Register workflow ModuleSpecs as workflow:<name> handlers."""
    for spec in specs:
        kind = f"workflow:{spec.name}"
        if registry.has(kind):
            continue
        registry.register(kind, _workflow_handler(spec),
                          requires_authorized=False,
                          concurrency_class="network", timeout_s=600)
    return registry


def _security_handler(engine, name: str):
    async def handler(ctx: NodeContext) -> dict:
        force = bool((ctx.input_ref or {}).get("force", False))
        results = await engine.run([name], force=force)
        return {"results": results}

    return handler


def register_security_modules(registry: HandlerRegistry, engine) -> HandlerRegistry:
    """Register every module of a SecurityEngine as security:<name> handlers."""
    names = list(getattr(engine, "modules", {}) or [])
    for name in names:
        kind = f"security:{name}"
        if registry.has(kind):
            continue
        registry.register(
            kind, _security_handler(engine, name),
            requires_authorized=name in OPT_IN_SECURITY_MODULES,
            concurrency_class="network", timeout_s=600, max_attempts=2)
    return registry


def build_default_registry(db, program_id: int, root: str,
                           workflow_specs=None) -> HandlerRegistry:
    """Registry with workflow + security handlers for one program/root."""
    registry = HandlerRegistry()
    if workflow_specs is None:
        from ...workflow.workflows import MODULES

        workflow_specs = MODULES
    register_workflow_modules(registry, workflow_specs)
    try:
        from ...security.engine import SecurityEngine

        engine = SecurityEngine(db, int(program_id), root)
        register_security_modules(registry, engine)
    except Exception as exc:  # registry must still be usable for workflow kinds
        registry.warnings.append(f"security handlers unavailable: {exc}")
    return registry


def _run_coro_sync(coro):
    """Run a coroutine from sync worker code (own loop if one is running)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    async def _runner():
        return await coro

    result: dict = {}

    def _thread() -> None:
        try:
            result["value"] = asyncio.run(_runner())
        except BaseException as exc:
            result["error"] = exc

    import threading

    thread = threading.Thread(target=_thread, daemon=True)
    thread.start()
    thread.join()
    if "error" in result:
        raise result["error"]
    return result.get("value")


def make_aek_task_handler(db, cfg_dict: dict | None = None):
    """Sync handler for TaskWorker/DistributedRunner task name ``aek``.

    Payload schema (TaskWorker passes payload; DistributedRunner adapter
    unwraps the task dict first)::

        {"program_id": 1, "root": "example.com",
         "nodes": [{"node_key": "a", "kind": "workflow:recon"}]}
        {"program_id": 1, "root": "example.com", "kind": "workflow:recon"}
        {"program_id": 1, "root": "example.com", "workflow": ["recon"]}
    """

    def _execute(payload: dict) -> dict:
        if not isinstance(payload, dict) or not payload.get("program_id"):
            raise ValueError("aek task payload requires program_id")
        program_id = int(payload["program_id"])
        root = str(payload.get("root") or "")
        registry = build_default_registry(db, program_id, root)
        from .service import ExecutionService

        service = ExecutionService(db, registry=registry,
                                   cfg_dict=cfg_dict or {})
        if payload.get("workflow"):
            out = _run_coro_sync(service.run_workflow(
                program_id, root, list(payload["workflow"]),
                force=bool(payload.get("force", False))))
            return {"execution_id": out["execution_id"],
                    "status": out["status"], "counts": out["counts"],
                    "results": out["results"]}
        nodes = payload.get("nodes")
        if not nodes and payload.get("kind"):
            nodes = [{"node_key": payload.get("node_key") or payload["kind"],
                      "kind": payload["kind"],
                      "input_ref": payload.get("input_ref") or {},
                      "deps": payload.get("deps") or []}]
        if not nodes:
            raise ValueError("aek task payload requires nodes, kind, or workflow")
        out = _run_coro_sync(service.run_nodes(
            program_id, root, list(nodes), trigger="task"))
        execution = out.get("execution") or {}
        return {"execution_id": execution.get("id"), "status": execution.get("status"),
                "counts": out.get("counts"), "nodes": out.get("nodes")}

    def handler(payload: dict) -> dict:
        return _execute(payload or {})

    return handler


def distributed_aek_handler(db, cfg_dict: dict | None = None):
    """DistributedRunner handler (receives the full task dict)."""
    execute = make_aek_task_handler(db, cfg_dict)

    def handler(task: dict) -> dict:
        payload = (task or {}).get("payload") or {}
        return execute(payload)

    return handler


def register_aek_task_handlers(worker, db, cfg_dict: dict | None = None) -> None:
    """Register the ``aek`` handler on a TaskWorker-like object."""
    worker.register("aek", make_aek_task_handler(db, cfg_dict))
