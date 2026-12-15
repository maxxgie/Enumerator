"""AEK scheduler: level-parallel DAG execution over ExecutionStore.

Semantics (see docs/ASSESSMENT_EXECUTION_KERNEL.md §6):
- ready = pending/ready, all deps completed, backoff elapsed
- per-concurrency-class semaphores bound parallel dispatch
- per-node timeout, exponential backoff with jitter, lease reclaim
- blocked/dead deps propagate blocked to dependents (with reasons)
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Callable
from datetime import UTC, datetime

from ...core.execution_store import TERMINAL_NODE_STATUSES
from .registry import NodeContext

DEFAULT_LIMITS = {"network": 32, "browser": 2, "cpu": 4, "io": 16}


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


class ExecutionScheduler:
    def __init__(self, store, registry, context_factory: Callable[[dict, int], NodeContext],
                 *, limits: dict[str, int] | None = None,
                 backoff_base: float = 0.5, backoff_cap: float = 30.0,
                 poll_interval: float = 0.05, worker: str = "aek",
                 lease_seconds: int = 120, on_event: Callable[[dict], None] | None = None):
        self.store = store
        self.registry = registry
        self.context_factory = context_factory
        self.limits = {**DEFAULT_LIMITS, **(limits or {})}
        self.backoff_base = float(backoff_base)
        self.backoff_cap = float(backoff_cap)
        self.poll_interval = float(poll_interval)
        self.worker = worker
        self.lease_seconds = int(lease_seconds)
        self.on_event = on_event
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._cancel_requested: set[int] = set()

    # -- events ------------------------------------------------------------
    def _emit(self, event: dict) -> None:
        if self.on_event is None:
            return
        try:
            self.on_event(event)
        except Exception:
            pass

    def request_cancel(self, execution_id: int) -> None:
        self._cancel_requested.add(int(execution_id))

    def _semaphore(self, cls: str) -> asyncio.Semaphore:
        if cls not in self._semaphores:
            limit = max(1, int(self.limits.get(cls, self.limits.get("network", 32))))
            self._semaphores[cls] = asyncio.Semaphore(limit)
        return self._semaphores[cls]

    def _retry_delay(self, attempts: int) -> float:
        base = min(self.backoff_cap, self.backoff_base * (2 ** max(0, attempts - 1)))
        return base * random.uniform(0.5, 1.5)

    # -- node execution ------------------------------------------------------
    async def _run_node(self, execution_id: int, node: dict) -> None:
        sem = self._semaphore(node.get("concurrency_class") or "network")
        async with sem:
            if int(execution_id) in self._cancel_requested:
                return
            entry = self.registry.get(node["kind"])
            ctx = self.context_factory(node, int(node.get("attempts") or 1))
            ctx.kind = node["kind"]
            ctx.node_key = node["node_key"]
            try:
                result = await asyncio.wait_for(
                    entry.handler(ctx), timeout=float(node.get("timeout_s") or entry.timeout_s))
            except TimeoutError:
                updated = self.store.fail_node(
                    node["id"], f"timeout after {node.get('timeout_s')}s",
                    retry_delay_s=self._retry_delay(int(node.get("attempts") or 1)))
                self._emit({"type": "node.failed", "execution_id": execution_id,
                            "node_key": node["node_key"], "error": "timeout",
                            "status": updated["status"] if updated else "dead"})
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # handler failure -> retry/dead per attempts
                updated = self.store.fail_node(
                    node["id"], f"{type(exc).__name__}: {exc}",
                    retry_delay_s=self._retry_delay(int(node.get("attempts") or 1)))
                self._emit({"type": "node.failed", "execution_id": execution_id,
                            "node_key": node["node_key"],
                            "error": f"{type(exc).__name__}: {exc}",
                            "status": updated["status"] if updated else "dead"})
                return
            if result is None:
                result = {}
            elif not isinstance(result, dict):
                result = {"result": result}
            try:
                self.store.complete_node(node["id"], result)
            except Exception as exc:
                updated = self.store.fail_node(
                    node["id"], f"persist result failed: {type(exc).__name__}: {exc}",
                    retry_delay_s=self._retry_delay(int(node.get("attempts") or 1)))
                self._emit({"type": "node.failed", "execution_id": execution_id,
                            "node_key": node["node_key"],
                            "error": f"persist result failed: {exc}",
                            "status": updated["status"] if updated else "dead"})
                return
            self._emit({"type": "node.completed", "execution_id": execution_id,
                        "node_key": node["node_key"]})

    # -- main loop -----------------------------------------------------------
    async def run(self, execution_id: int) -> dict:
        execution_id = int(execution_id)
        ex = self.store.get_execution(execution_id)
        if ex is None:
            raise ValueError(f"unknown execution {execution_id}")
        self.store.set_execution_status(execution_id, "running")
        self._emit({"type": "execution.started", "execution_id": execution_id})
        running: dict[asyncio.Task, int] = {}
        try:
            while True:
                if execution_id in self._cancel_requested:
                    for task in running:
                        task.cancel()
                    if running:
                        await asyncio.gather(*running, return_exceptions=True)
                    break
                self.store.reclaim_expired_leases(
                    execution_id, lease_seconds=self.lease_seconds)
                nodes = self.store.list_nodes(execution_id)
                by_key = {n["node_key"]: n for n in nodes}

                # propagate blocked: dep blocked/dead/cancelled -> dependent blocked
                progressed_block = False
                for node in nodes:
                    if node["status"] not in ("pending", "ready"):
                        continue
                    bad = [d for d in node["deps"]
                           if by_key.get(d, {}).get("status") in ("blocked", "dead", "cancelled")]
                    if bad:
                        self.store.block_node(
                            node["id"], "dependency not completed: " + ", ".join(bad))
                        self._emit({"type": "node.blocked", "execution_id": execution_id,
                                    "node_key": node["node_key"], "deps": bad})
                        progressed_block = True
                if progressed_block:
                    continue

                now = datetime.now(UTC)
                dispatched = False
                for node in nodes:
                    if node["status"] not in ("pending", "ready"):
                        continue
                    if node["id"] in running.values():
                        continue
                    if not all(by_key.get(d, {}).get("status") == "completed"
                               for d in node["deps"]):
                        continue
                    nxt = _parse(node.get("next_attempt_at"))
                    if nxt is not None and nxt > now:
                        continue
                    if not self.registry.has(node["kind"]):
                        self.store.fail_node(
                            node["id"],
                            f"no handler registered for kind {node['kind']!r}",
                            retryable=False)
                        self._emit({"type": "node.failed", "execution_id": execution_id,
                                    "node_key": node["node_key"],
                                    "error": "no handler", "status": "dead"})
                        dispatched = True
                        continue
                    claimed = self.store.claim_node(node["id"], worker=self.worker)
                    if claimed is None:
                        continue
                    self._emit({"type": "node.claimed", "execution_id": execution_id,
                                "node_key": node["node_key"], "attempt": claimed["attempts"]})
                    task = asyncio.create_task(self._run_node(execution_id, claimed))
                    running[task] = claimed["id"]
                    dispatched = True

                nodes = self.store.list_nodes(execution_id)
                if all(n["status"] in TERMINAL_NODE_STATUSES for n in nodes):
                    # cancel any stragglers (should be none: running => running status)
                    break
                if running:
                    done, _pending = await asyncio.wait(
                        set(running), timeout=self.poll_interval,
                        return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        running.pop(task, None)
                        if task.cancelled():
                            continue
                        exc = task.exception() if not task.cancelled() else None
                        if exc is not None and not isinstance(exc, asyncio.CancelledError):
                            # _run_node handles handler errors itself; this is a bug path
                            self._emit({"type": "node.failed", "execution_id": execution_id,
                                        "error": str(exc), "status": "dead"})
                    continue
                if not dispatched:
                    # waiting on backoff timers only (or a dep cycle slipped through)
                    pending = [n for n in nodes if n["status"] in ("pending", "ready")]
                    if not pending:
                        break
                    await asyncio.sleep(self.poll_interval)
        finally:
            self._cancel_requested.discard(execution_id)

        status = self.store.execution_status(execution_id)
        counts = status["counts"]
        ex_now = self.store.get_execution(execution_id) or {}
        if ex_now.get("status") == "cancelled":
            final = "cancelled"
        elif counts.get("dead") or counts.get("blocked") or counts.get("running") \
                or counts.get("pending") or counts.get("ready"):
            bad = [n["node_key"] for n in status["nodes"]
                   if n["status"] != "completed"]
            final = "failed"
            self.store.set_execution_status(
                execution_id, final,
                error="incomplete nodes: " + ", ".join(sorted(bad)[:20]))
            self._emit({"type": "execution.failed", "execution_id": execution_id,
                        "nodes": bad})
            return self.store.execution_status(execution_id)
        else:
            final = "completed"
        self.store.set_execution_status(execution_id, final)
        self._emit({"type": f"execution.{final}", "execution_id": execution_id})
        return self.store.execution_status(execution_id)
