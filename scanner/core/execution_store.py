"""AEK execution persistence — first slice extracted from the Database facade.

All DB access for Execution / ExecutionNode / ActionProposal lives here.
``Database`` gains thin delegators (``create_execution`` etc. are intentionally
*not* added to db.py yet; callers use ``ExecutionStore(db)`` directly so the
god-class does not grow). JSON columns follow the codebase Text+"{}" pattern.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from .db_models import ActionProposal, Execution, ExecutionNode, Task, TaskRun, _now

TERMINAL_NODE_STATUSES = {"completed", "dead", "blocked", "cancelled"}


def _loads(value, default):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _dumps(value) -> str:
    return json.dumps(value if value is not None else {}, default=str)


def idempotency_key(program_id: int, root: str, kind: str, input_ref: dict,
                    execution_id: int | None = None,
                    node_key: str | None = None) -> str:
    material = json.dumps(
        {"program_id": program_id, "root": root, "kind": kind,
         "node_key": node_key,
         "input_ref": input_ref or {}, "execution_id": execution_id},
        sort_keys=True, default=str)
    return hashlib.sha256(material.encode()).hexdigest()


def execution_dict(row: Execution) -> dict:
    return {
        "id": row.id, "program_id": row.program_id, "root": row.root,
        "trigger": row.trigger, "status": row.status,
        "config_snapshot": _loads(row.config_snapshot, {}),
        "budget": _loads(row.budget, {}),
        "parent_execution_id": row.parent_execution_id,
        "created_at": row.created_at, "finished_at": row.finished_at,
        "error": row.error,
    }


def node_dict(row: ExecutionNode) -> dict:
    return {
        "id": row.id, "execution_id": row.execution_id, "task_id": row.task_id,
        "node_key": row.node_key, "kind": row.kind,
        "deps": _loads(row.deps, []), "input_ref": _loads(row.input_ref, {}),
        "idempotency_key": row.idempotency_key, "status": row.status,
        "attempts": row.attempts, "max_attempts": row.max_attempts,
        "timeout_s": row.timeout_s,
        "requires_authorized": bool(row.requires_authorized),
        "concurrency_class": row.concurrency_class,
        "result": _loads(row.result, None), "error": row.error,
        "next_attempt_at": row.next_attempt_at,
        "heartbeat_at": row.heartbeat_at,
        "started_at": row.started_at, "finished_at": row.finished_at,
    }


def proposal_dict(row: ActionProposal) -> dict:
    return {
        "id": row.id, "program_id": row.program_id,
        "execution_id": row.execution_id, "engine_kind": row.engine_kind,
        "target_ref": _loads(row.target_ref, {}),
        "hypothesis_id": row.hypothesis_id, "confidence": row.confidence,
        "est_cost": _loads(row.est_cost, {}),
        "requires_authorized": bool(row.requires_authorized),
        "disposition": row.disposition, "reason": row.reason,
        "decided_by": row.decided_by, "created_at": row.created_at,
        "decided_at": row.decided_at,
    }


class ExecutionStore:
    def __init__(self, db):
        self.db = db

    # ---- executions -----------------------------------------------------
    def create_execution(self, program_id: int, root: str, *,
                         trigger: str = "manual",
                         config_snapshot: dict | None = None,
                         budget: dict | None = None,
                         parent_execution_id: int | None = None) -> dict:
        with self.db.session() as s:
            row = Execution(
                program_id=int(program_id), root=root, trigger=trigger,
                status="pending",
                config_snapshot=_dumps(config_snapshot or {}),
                budget=_dumps(budget or {}),
                parent_execution_id=parent_execution_id,
                created_at=_now())
            s.add(row)
            s.commit()
            return execution_dict(row)

    def get_execution(self, execution_id: int) -> dict | None:
        with self.db.session() as s:
            row = s.get(Execution, int(execution_id))
            return execution_dict(row) if row else None

    def list_executions(self, program_id: int, *, limit: int = 50,
                        offset: int = 0) -> list[dict]:
        with self.db.session() as s:
            rows = s.execute(
                select(Execution)
                .where(Execution.program_id == int(program_id))
                .order_by(Execution.id.desc())
                .offset(max(0, int(offset))).limit(max(1, int(limit)))
            ).scalars().all()
            return [execution_dict(r) for r in rows]

    def set_execution_status(self, execution_id: int, status: str,
                             error: str | None = None) -> None:
        with self.db.session() as s:
            row = s.get(Execution, int(execution_id))
            if not row:
                return
            row.status = status
            if error:
                row.error = error[:4000]
            if status in ("completed", "failed", "cancelled"):
                row.finished_at = _now()
            s.commit()

    def cancel_execution(self, execution_id: int) -> None:
        with self.db.session() as s:
            s.execute(
                update(ExecutionNode)
                .where(ExecutionNode.execution_id == int(execution_id),
                       ExecutionNode.status.in_(["pending", "ready", "blocked"]))
                .values(status="cancelled", updated_at=_now()))
            row = s.get(Execution, int(execution_id))
            if row:
                row.status = "cancelled"
                row.finished_at = _now()
            s.commit()

    # ---- nodes ----------------------------------------------------------
    def add_node(self, execution_id: int, *, node_key: str, kind: str,
                 deps: list[str] | None = None,
                 input_ref: dict | None = None,
                 requires_authorized: bool = False,
                 concurrency_class: str = "network",
                 timeout_s: int = 600, max_attempts: int = 3,
                 status: str = "pending", result: dict | None = None,
                 error: str | None = None) -> dict:
        with self.db.session() as s:
            ex = s.get(Execution, int(execution_id))
            if ex is None:
                raise ValueError(f"unknown execution {execution_id}")
            key = idempotency_key(ex.program_id, ex.root, kind,
                                  input_ref or {},
                                  execution_id=int(execution_id),
                                  node_key=node_key)
            existing = s.execute(
                select(ExecutionNode).where(
                    ExecutionNode.idempotency_key == key)).scalar_one_or_none()
            if existing is not None:
                return node_dict(existing)
            existing = s.execute(
                select(ExecutionNode).where(
                    ExecutionNode.execution_id == int(execution_id),
                    ExecutionNode.node_key == node_key)).scalar_one_or_none()
            if existing is not None:
                return node_dict(existing)
            row = ExecutionNode(
                execution_id=int(execution_id), node_key=node_key, kind=kind,
                deps=_dumps(list(deps or [])),
                input_ref=_dumps(input_ref or {}),
                idempotency_key=key, status=status,
                max_attempts=max(1, int(max_attempts)),
                timeout_s=max(1, int(timeout_s)),
                requires_authorized=bool(requires_authorized),
                concurrency_class=concurrency_class or "network",
                result=_dumps(result) if result is not None else None,
                error=error, created_at=_now(), updated_at=_now())
            s.add(row)
            try:
                s.commit()
            except IntegrityError:
                s.rollback()
                existing = s.execute(
                    select(ExecutionNode).where(
                        ExecutionNode.idempotency_key == key)).scalar_one_or_none()
                if existing is not None:
                    return node_dict(existing)
                raise
            return node_dict(row)

    def get_node(self, node_id: int) -> dict | None:
        with self.db.session() as s:
            row = s.get(ExecutionNode, int(node_id))
            return node_dict(row) if row else None

    def list_nodes(self, execution_id: int) -> list[dict]:
        with self.db.session() as s:
            rows = s.execute(
                select(ExecutionNode)
                .where(ExecutionNode.execution_id == int(execution_id))
                .order_by(ExecutionNode.id)).scalars().all()
            return [node_dict(r) for r in rows]

    def completed_result_for(self, program_id: int, root: str, kind: str,
                             input_ref: dict) -> dict | None:
        """Stored result of a previously completed node with this key."""
        with self.db.session() as s:
            rows = s.execute(
                select(ExecutionNode)
                .join(Execution, ExecutionNode.execution_id == Execution.id)
                .where(Execution.program_id == int(program_id),
                       Execution.root == root,
                       ExecutionNode.kind == kind,
                       ExecutionNode.status == "completed")
                .order_by(ExecutionNode.id.desc())).scalars().all()
            for row in rows:
                if (_loads(row.input_ref, {}) or {}) == (input_ref or {}):
                    return node_dict(row)["result"]
            return None

    def claim_node(self, node_id: int, worker: str = "aek") -> dict | None:
        """Atomic claim (guarded UPDATE ... RETURNING, cf. claim_task)."""
        with self.db.session() as s:
            now = _now()
            row = s.execute(
                update(ExecutionNode)
                .where(ExecutionNode.id == int(node_id),
                       ExecutionNode.status.in_(["pending", "ready"]))
                .values(status="running", attempts=ExecutionNode.attempts + 1,
                        started_at=now, heartbeat_at=now, updated_at=now)
                .returning(ExecutionNode)).scalars().first()
            if row is None:
                return None
            task = Task(name=row.kind, queue="aek",
                        payload=row.input_ref or "{}",
                        status="running", attempts=row.attempts,
                        max_attempts=row.max_attempts, run_at=now,
                        worker=worker, heartbeat_at=now, created_at=now,
                        updated_at=now)
            s.add(task)
            s.flush()
            s.add(TaskRun(task_id=task.id, worker=worker, status="started",
                          started_at=now))
            row.task_id = task.id
            s.commit()
            return node_dict(row)

    def heartbeat_node(self, node_id: int) -> None:
        with self.db.session() as s:
            s.execute(
                update(ExecutionNode)
                .where(ExecutionNode.id == int(node_id))
                .values(heartbeat_at=_now(), updated_at=_now()))
            s.commit()

    def _sync_task(self, s, row: ExecutionNode, status: str,
                   result: dict | None = None, error: str | None = None) -> None:
        if not row.task_id:
            return
        task = s.get(Task, row.task_id)
        if task is not None:
            task.status = status
            task.updated_at = _now()
            if result is not None:
                task.result = _dumps(result)
            if error:
                task.error = error[:4000]

    def complete_node(self, node_id: int, result: dict | None) -> dict | None:
        with self.db.session() as s:
            row = s.get(ExecutionNode, int(node_id))
            if row is None:
                return None
            row.status = "completed"
            row.result = _dumps(result or {})
            row.error = None
            row.finished_at = _now()
            row.updated_at = row.finished_at
            self._sync_task(s, row, "done", result=result or {})
            s.commit()
            return node_dict(row)

    def fail_node(self, node_id: int, error: str, *, retry_delay_s: float = 0.0,
                  retryable: bool = True) -> dict | None:
        with self.db.session() as s:
            row = s.get(ExecutionNode, int(node_id))
            if row is None:
                return None
            row.error = (error or "")[:4000]
            row.updated_at = _now()
            if retryable and row.attempts < row.max_attempts:
                row.status = "ready"
                nxt = datetime.now(UTC) + timedelta(seconds=max(0.0, retry_delay_s))
                row.next_attempt_at = nxt.isoformat()
                self._sync_task(s, row, "queued", error=row.error)
            else:
                row.status = "dead"
                row.finished_at = _now()
                self._sync_task(s, row, "dead", error=row.error)
            s.commit()
            return node_dict(row)

    def block_node(self, node_id: int, reason: str) -> dict | None:
        with self.db.session() as s:
            row = s.get(ExecutionNode, int(node_id))
            if row is None:
                return None
            row.status = "blocked"
            row.error = (reason or "blocked")[:4000]
            row.updated_at = _now()
            s.commit()
            return node_dict(row)

    def reclaim_expired_leases(self, execution_id: int, *,
                               lease_seconds: int = 120) -> int:
        cutoff = datetime.now(UTC) - timedelta(seconds=max(1, int(lease_seconds)))

        def _parse(ts):
            try:
                dt = datetime.fromisoformat(ts) if ts else None
            except ValueError:
                return None
            if dt is not None and dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt

        reclaimed = 0
        with self.db.session() as s:
            rows = s.execute(
                select(ExecutionNode).where(
                    ExecutionNode.execution_id == int(execution_id),
                    ExecutionNode.status == "running")).scalars().all()
            for row in rows:
                hb = _parse(row.heartbeat_at or row.started_at)
                if hb is None or hb < cutoff:
                    row.error = "lease expired"
                    row.updated_at = _now()
                    if row.attempts < row.max_attempts:
                        row.status = "ready"
                        row.next_attempt_at = None
                    else:
                        row.status = "dead"
                        row.finished_at = _now()
                    reclaimed += 1
            if reclaimed:
                s.commit()
        return reclaimed

    def execution_status(self, execution_id: int) -> dict:
        ex = self.get_execution(execution_id)
        nodes = self.list_nodes(execution_id)
        counts: dict[str, int] = {}
        for n in nodes:
            counts[n["status"]] = counts.get(n["status"], 0) + 1
        total = len(nodes)
        done = counts.get("completed", 0)
        return {
            "execution": ex, "counts": counts, "total": total,
            "progress": (done / total) if total else 1.0,
            "nodes": nodes,
        }

    # ---- proposals --------------------------------------------------------
    def record_proposal(self, program_id: int, *, engine_kind: str,
                        target_ref: dict | None = None,
                        confidence: float = 0.0,
                        hypothesis_id: int | None = None,
                        est_cost: dict | None = None,
                        requires_authorized: bool = False,
                        execution_id: int | None = None) -> dict:
        with self.db.session() as s:
            row = ActionProposal(
                program_id=int(program_id), execution_id=execution_id,
                engine_kind=engine_kind,
                target_ref=_dumps(target_ref or {}),
                hypothesis_id=hypothesis_id,
                confidence=float(confidence or 0.0),
                est_cost=_dumps(est_cost or {}),
                requires_authorized=bool(requires_authorized),
                disposition="pending", created_at=_now())
            s.add(row)
            s.commit()
            return proposal_dict(row)

    def list_proposals(self, program_id: int, *,
                       disposition: str | None = None,
                       limit: int = 50, offset: int = 0) -> list[dict]:
        with self.db.session() as s:
            q = (select(ActionProposal)
                 .where(ActionProposal.program_id == int(program_id))
                 .order_by(ActionProposal.id.desc()))
            if disposition:
                q = q.where(ActionProposal.disposition == disposition)
            rows = s.execute(
                q.offset(max(0, int(offset)))
                .limit(max(1, int(limit)))).scalars().all()
            return [proposal_dict(r) for r in rows]

    def decide_proposal(self, proposal_id: int, disposition: str, *,
                        reason: str = "", decided_by: str = "") -> dict | None:
        with self.db.session() as s:
            row = s.get(ActionProposal, int(proposal_id))
            if row is None:
                return None
            row.disposition = disposition
            row.reason = (reason or "")[:4000]
            row.decided_by = decided_by or ""
            row.decided_at = _now()
            s.commit()
            return proposal_dict(row)

    def delete_execution(self, execution_id: int) -> None:
        """Test/maintenance helper: remove an execution and its nodes."""
        with self.db.session() as s:
            s.execute(delete(ExecutionNode).where(
                ExecutionNode.execution_id == int(execution_id)))
            s.execute(delete(Execution).where(
                Execution.id == int(execution_id)))
            s.commit()
