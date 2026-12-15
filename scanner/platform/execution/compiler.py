"""AEK plan compiler: operator intent -> execution DAG (pure, no execution)."""

from __future__ import annotations


def topo_order(selected: list[str], deps_map: dict[str, list[str]]) -> list[str]:
    """DFS topo-sort (same contract as WorkflowEngine._order)."""
    ordered: list[str] = []
    visiting: set[str] = set()

    def visit(name: str) -> None:
        if name in ordered:
            return
        if name in visiting:
            raise ValueError(f"dependency cycle at {name}")
        if name not in deps_map:
            raise ValueError(f"unknown module: {name}")
        visiting.add(name)
        for dep in deps_map[name]:
            visit(dep)
        visiting.remove(name)
        ordered.append(name)

    for name in selected:
        visit(name)
    return ordered


def compile_workflow_plan(specs, selected: list[str], *,
                          completed: dict[str, dict] | None = None,
                          force: bool = False,
                          strict: bool = False) -> dict:
    """Compile workflow ModuleSpecs into an execution plan.

    ``completed`` maps module name -> stored result for modules whose
    workflow state is already completed; unless ``force``, those nodes are
    preset-completed (scheduler treats them as satisfied; adapters report
    them as ``skipped``, preserving legacy semantics).
    """
    specs = list(specs)
    by_name = {s.name: s for s in specs}
    deps_map = {s.name: list(s.dependencies or []) for s in specs}
    completed = completed or {}
    if strict:
        ordered = [s for s in selected if s in by_name]
        # validate names eagerly
        for name in selected:
            if name not in by_name:
                raise ValueError(f"unknown module: {name}")
    else:
        ordered = topo_order(list(selected), deps_map)
    wanted = set(ordered)
    nodes: list[dict] = []
    for name in ordered:
        spec = by_name[name]
        deps = [d for d in (spec.dependencies or []) if d in wanted]
        node: dict = {
            "node_key": name,
            "kind": f"workflow:{name}",
            "deps": deps,
            "input_ref": {},
            "requires_authorized": False,
            "concurrency_class": "network",
            "timeout_s": 600,
            "max_attempts": 3,
        }
        if not force and name in completed:
            node["preset_status"] = "completed"
            node["preset_result"] = completed[name] or {}
        elif strict:
            missing = [d for d in (spec.dependencies or [])
                       if d not in completed]
            if missing:
                node["preset_status"] = "blocked"
                node["preset_error"] = "missing dependencies: " + ", ".join(missing)
        nodes.append(node)
    return {"nodes": nodes, "budget": {"max_nodes": len(nodes)}}


def compile_security_plan(check_names: list[str], *,
                          opt_in_modules: set[str] | frozenset[str] = frozenset(),
                          force: bool = False) -> dict:
    """Compile security check names into independent (parallel) nodes."""
    nodes = []
    for name in check_names:
        nodes.append({
            "node_key": f"security:{name}",
            "kind": f"security:{name}",
            "deps": [],
            "input_ref": {"force": bool(force)},
            "requires_authorized": name in opt_in_modules,
            "concurrency_class": "network",
            "timeout_s": 600,
            "max_attempts": 2,
        })
    return {"nodes": nodes, "budget": {"max_nodes": len(nodes)}}


def compile_generic_plan(nodes: list[dict]) -> dict:
    """Validate and normalise an explicit node list (planner/proposal path)."""
    keys = {n["node_key"] for n in nodes}
    out = []
    for n in nodes:
        deps = [d for d in (n.get("deps") or []) if d in keys]
        out.append({
            "node_key": n["node_key"],
            "kind": n["kind"],
            "deps": deps,
            "input_ref": n.get("input_ref") or {},
            "requires_authorized": bool(n.get("requires_authorized", False)),
            "concurrency_class": n.get("concurrency_class") or "network",
            "timeout_s": int(n.get("timeout_s") or 600),
            "max_attempts": int(n.get("max_attempts") or 3),
            **({"preset_status": n["preset_status"]} if n.get("preset_status") else {}),
            **({"preset_result": n["preset_result"]} if n.get("preset_result") is not None else {}),
            **({"preset_error": n["preset_error"]} if n.get("preset_error") else {}),
        })
    # cycle check via topo order over node_keys
    topo_order([n["node_key"] for n in out],
               {n["node_key"]: n["deps"] for n in out})
    return {"nodes": out, "budget": {"max_nodes": len(out)}}
