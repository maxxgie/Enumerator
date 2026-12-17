"""Contract-driven workflow planning (Phase 7).

The planner derives execution order from module contracts instead of
fixed stage lists: a module runs after the producers of the knowledge
kinds it *requires*. Optional inputs are enrichment, not prerequisites.
Mutual producers (e.g. recon and pipeline both producing and
consuming ``asset``) form cycles; strongly-connected components are
condensed and ordered as one block after their external dependencies,
with a deterministic alphabetical order inside the block.
"""

from __future__ import annotations

from .model import ModuleContract
from .registry import ModuleRegistry


def _edges(contracts) -> dict[str, set[str]]:
    """name -> names (within the set) that must run before it."""
    by_kind: dict[str, list[str]] = {}
    for contract in contracts:
        for kind in contract.output_kinds:
            by_kind.setdefault(kind, []).append(contract.name)
    edges: dict[str, set[str]] = {c.name: set() for c in contracts}
    for contract in contracts:
        for kind in contract.required_kinds:
            for producer in by_kind.get(kind, []):
                if producer != contract.name:
                    edges[contract.name].add(producer)
    return edges


def _sccs(names: list[str], edges: dict[str, set[str]]) -> list[list[str]]:
    """Kosaraju SCC decomposition (iterative, deterministic)."""
    followers: dict[str, set[str]] = {n: set() for n in names}
    for node, deps in edges.items():
        for dep in deps:
            followers[dep].add(node)

    visited: set[str] = set()
    finish_order: list[str] = []
    for start in sorted(names):
        if start in visited:
            continue
        stack = [(start, False)]
        while stack:
            node, expanded = stack.pop()
            if expanded:
                finish_order.append(node)
                continue
            if node in visited:
                continue
            visited.add(node)
            stack.append((node, True))
            for nxt in sorted(followers[node], reverse=True):
                if nxt not in visited:
                    stack.append((nxt, False))

    assigned: set[str] = set()
    comps: list[list[str]] = []
    for start in reversed(finish_order):
        if start in assigned:
            continue
        comp: list[str] = []
        comp_stack: list[str] = [start]
        assigned.add(start)
        while comp_stack:
            node = comp_stack.pop()
            comp.append(node)
            for dep in edges[node]:
                if dep not in assigned:
                    assigned.add(dep)
                    comp_stack.append(dep)
        comps.append(sorted(comp))
    return comps


def _topo_order(names: list[str], edges: dict[str, set[str]]) -> list[str]:
    comps = _sccs(names, edges)
    comp_of = {n: i for i, comp in enumerate(comps) for n in comp}
    comp_deps: dict[int, set[int]] = {i: set() for i in range(len(comps))}
    for node, deps in edges.items():
        for dep in deps:
            if comp_of[dep] != comp_of[node]:
                comp_deps[comp_of[node]].add(comp_of[dep])
    ordered: list[str] = []
    placed: set[int] = set()
    remaining = set(range(len(comps)))
    while remaining:
        ready = sorted(
            (i for i in remaining if comp_deps[i] <= placed),
            key=lambda i: comps[i][0])
        if not ready:  # unreachable after condensation; stay deterministic
            ready = [min(remaining, key=lambda i: comps[i][0])]
        for comp_idx in ready:
            ordered.extend(comps[comp_idx])
            placed.add(comp_idx)
            remaining.discard(comp_idx)
    return ordered


def plan_modules(registry: ModuleRegistry,
                 capabilities: set[str] | None = None,
                 kinds: set[str] | None = None,
                 only: set[str] | None = None) -> list[str]:
    """Ordered module names satisfying capability/kind goals.

    With goals, the plan is the transitive producer closure needed to
    supply the required kinds (plus direct capability matches); with
    ``only``, planning is restricted to that module subset; without
    goals, every registered module is ordered.
    """
    contracts = registry.list()
    if only is not None:
        contracts = [c for c in contracts if c.name in only]
    elif capabilities or kinds:
        selected: dict[str, ModuleContract] = {}
        for contract in contracts:
            if (capabilities and capabilities & set(contract.capabilities)) or (kinds and kinds & set(contract.output_kinds)):
                selected[contract.name] = contract
        changed = True
        while changed:
            changed = False
            for contract in list(selected.values()):
                for kind in contract.required_kinds:
                    for producer in registry.producers(kind):
                        if producer.name not in selected:
                            selected[producer.name] = producer
                            changed = True
        contracts = [c for c in contracts if c.name in selected]
    edges = _edges(contracts)
    return _topo_order([c.name for c in contracts], edges)


def plan_stages(registry: ModuleRegistry) -> list[str]:
    """Ordered workflow-stage names (``workflow:<stage>`` contracts)."""
    stages = {c.name for c in registry.list()
              if c.name.startswith("workflow:")}
    if not stages:
        return []
    return plan_modules(registry, only=stages)
