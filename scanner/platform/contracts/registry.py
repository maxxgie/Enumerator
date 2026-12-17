"""Module registry + health (Phases 12-13).

The registry is the platform's directory of module contracts. Plugins
register a contract and immediately become discoverable as producers,
consumers, event publishers/subscribers, and workflow candidates —
no core changes required. Health merges the static contract with
observed execution evidence from the jobs/security-run tables when a
database is available; unavailable facts stay explicitly unknown.
"""

from __future__ import annotations

import threading
from datetime import datetime
from typing import List

from .model import ModuleContract

_ERROR_STATUSES = {"failed", "error", "dead"}


def _duration_seconds(start, end) -> float | None:
    """Seconds between two ISO timestamps, or None when unknown."""
    try:
        t0 = datetime.fromisoformat(str(start))
        t1 = datetime.fromisoformat(str(end))
        delta = (t1 - t0).total_seconds()
    except (TypeError, ValueError):
        return None
    return delta if delta >= 0 else None


def _reachability(contracts) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """(unreachable_reasons, missing_kinds) keyed by module name.

    A module is unreachable when one of its *required* knowledge kinds
    has no producer in the registry, or when every producer of a
    required kind is itself unreachable — propagated to a fixpoint so
    dead chains surface at every dependent. Cycles whose external
    dependencies are satisfiable stay reachable (matching the
    planner's SCC condensation), and a kind with at least one reachable
    producer satisfies its consumers.
    """
    by_kind: dict[str, list[str]] = {}
    for contract in contracts:
        for kind in contract.output_kinds:
            by_kind.setdefault(kind, []).append(contract.name)
    missing: dict[str, list[str]] = {}
    reasons: dict[str, list[str]] = {}
    for contract in contracts:
        lacking = sorted({k for k in contract.required_kinds
                          if k not in by_kind})
        missing[contract.name] = lacking
        if lacking:
            reasons[contract.name] = [
                f"no producer for kind '{kind}'" for kind in lacking]
    changed = True
    while changed:
        changed = False
        for contract in contracts:
            if contract.name in reasons:
                continue
            contract_reasons = []
            for kind in sorted(set(contract.required_kinds)):
                producers = by_kind.get(kind) or []
                if producers and all(p in reasons for p in producers):
                    contract_reasons.append(
                        f"kind '{kind}' produced only by unreachable "
                        f"module(s): {', '.join(sorted(producers))}")
            if contract_reasons:
                reasons[contract.name] = contract_reasons
                changed = True
    return reasons, missing


class ModuleRegistry:
    def __init__(self) -> None:
        self._contracts: dict[str, ModuleContract] = {}
        self._lock = threading.Lock()

    def register(self, contract: ModuleContract,
                 replace: bool = False) -> ModuleContract:
        with self._lock:
            existing = self._contracts.get(contract.name)
            if existing is not None and not replace:
                raise ValueError(
                    f"module contract already registered: {contract.name}")
            self._contracts[contract.name] = contract
        return contract

    def unregister(self, name: str) -> bool:
        with self._lock:
            return self._contracts.pop(name, None) is not None

    def get(self, name: str) -> ModuleContract | None:
        with self._lock:
            return self._contracts.get(name)

    def __contains__(self, name: str) -> bool:
        return self.get(name) is not None

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._contracts)

    def list(self, category: str | None = None,
             capability: str | None = None) -> list[ModuleContract]:
        with self._lock:
            contracts = list(self._contracts.values())
        if category:
            contracts = [c for c in contracts if c.category == category]
        if capability:
            contracts = [c for c in contracts
                         if capability in c.capabilities]
        return sorted(contracts, key=lambda c: c.name)

    def producers(self, kind: str) -> List[ModuleContract]:
        return [c for c in self.list() if c.produces(kind)]

    def consumers(self, kind: str) -> List[ModuleContract]:
        return [c for c in self.list() if c.consumes(kind)]

    def publishers(self, event_kind: str) -> List[ModuleContract]:
        return [c for c in self.list() if event_kind in c.publishes]

    def subscribers(self, event_kind: str) -> List[ModuleContract]:
        return [c for c in self.list()
                if event_kind in c.consumes_events]

    def register_all(self, contracts, replace: bool = False) -> int:
        count = 0
        for contract in contracts:
            self.register(contract, replace=replace)
            count += 1
        return count

    def to_dict(self, db=None) -> List[dict]:
        health = self.health(db) if db is not None else {}
        rows = []
        for contract in self.list():
            row = contract.to_dict()
            if contract.name in health:
                row["health"] = health[contract.name]
            rows.append(row)
        return rows

    def health(self, db=None) -> dict[str, dict]:
        """Per-module status/version/availability/last-run/errors.

        Status is derived from observed job rows whose root/result text
        mentions the module (or its bare stage name), plus the latest
        security run for ``security:<check>`` contracts. A module whose
        required kinds can never be supplied (no producer in the
        registry, or producers that are themselves unreachable) reports
        status ``unreachable`` with ``unreachable_reasons`` and
        ``missing_kinds``; execution evidence is still counted. With no
        database the contract alone proves availability only.
        """
        result: dict[str, dict] = {}
        jobs: list[dict] = []
        runs: list[dict] = []
        if db is not None:
            try:
                jobs = db.list_jobs(limit=500)
            except Exception:
                jobs = []
            try:
                runs = db.list_security_runs(limit=500)
            except Exception:
                runs = []
        contracts = self.list()
        unreachable, missing = _reachability(contracts)
        for contract in contracts:
            bare = contract.name.split(":", 1)[-1]
            matched = [j for j in jobs
                       if bare and bare in (
                           str(j.get("root") or "")
                           + str(j.get("result") or ""))]
            check_runs = []
            if contract.name.startswith("security:"):
                check = contract.name.split(":", 1)[1]
                check_runs = [r for r in runs
                              if str(r.get("check_name") or "") == check]
            last_run = None
            errors = 0
            last_duration = None
            for row in matched:
                stamp = row.get("updated_at") or row.get("created_at")
                if stamp and (last_run is None or str(stamp) > last_run):
                    last_run = str(stamp)
                    last_duration = _duration_seconds(
                        row.get("created_at"), row.get("updated_at"))
                if str(row.get("status") or "").lower() in _ERROR_STATUSES:
                    errors += 1
            for row in check_runs:
                stamp = (row.get("finished_at") or row.get("started_at")
                         or row.get("created_at"))
                if stamp and (last_run is None or str(stamp) > last_run):
                    last_run = str(stamp)
                    last_duration = _duration_seconds(
                        row.get("started_at") or row.get("created_at"),
                        stamp)
                if str(row.get("status") or "").lower() in _ERROR_STATUSES:
                    errors += 1
            if errors:
                status = "degraded"
            elif contract.name in unreachable:
                status = "unreachable"
            elif matched or check_runs:
                status = "ok"
            else:
                status = "available"
            executions = len(matched) + len(check_runs)
            result[contract.name] = {
                "status": status,
                "version": contract.version,
                "available": True,
                "reachable": contract.name not in unreachable,
                "unreachable_reasons": unreachable.get(contract.name, []),
                "missing_kinds": missing.get(contract.name, []),
                "last_run": last_run,
                "errors": errors,
                "executions": executions,
                "error_rate": (round(errors / executions, 4)
                               if executions else 0.0),
                "last_duration_seconds": last_duration,
            }
        return result


DEFAULT_REGISTRY = ModuleRegistry()
_BUILTINS_LOADED = False
_BUILTINS_LOCK = threading.Lock()


def ensure_builtins(db=None, registry: ModuleRegistry | None = None
                    ) -> ModuleRegistry:
    """Register derived builtin contracts once (idempotent)."""
    global _BUILTINS_LOADED
    target = registry or DEFAULT_REGISTRY
    with _BUILTINS_LOCK:
        if target is DEFAULT_REGISTRY and _BUILTINS_LOADED and db is None:
            return target
        from .capabilities import build_builtin_contracts

        target.register_all(build_builtin_contracts(db), replace=True)
        if target is DEFAULT_REGISTRY:
            _BUILTINS_LOADED = True
    return target
