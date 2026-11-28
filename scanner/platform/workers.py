"""Distributed worker coordination (Phase 7).

Real, DB-backed coordination built on the existing ``Database`` facade and the
``Meta`` key/value table (no new infrastructure required):

- Worker registry with heartbeat + discovery + status tracking.
- Load balancing (least-loaded alive worker).
- Health persistence (worker health snapshot stored in ``worker_nodes.meta``).
- Distributed scan locking + duplicate-scan prevention (lock keys in ``Meta``).
- Scan timeout enforcement and execution history.
- Resource quotas / organization scan limits.
- Cancellation propagation (cancel flags in ``Meta``).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from ..core.db import Database


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(ts)
    except Exception:  # noqa: BLE001
        return None


class WorkerRegistry:
    """Worker registration, heartbeat, discovery, balancing and health."""

    def __init__(self, db: Database, stale_seconds: int = 60):
        self.db = db
        self.stale_seconds = stale_seconds

    def register(self, worker_id: str, hostname: str = "",
                 capacity: int = 1) -> dict:
        return self.db.register_worker(worker_id, hostname, capacity)

    def heartbeat(self, worker_id: str, status: str = "idle",
                  load: int = 0, health: dict | None = None) -> dict | None:
        w = self.db.heartbeat_worker(worker_id, status, load)
        if w is not None and health is not None:
            self._persist_health(worker_id, health)
        return w

    def _persist_health(self, worker_id: str, health: dict) -> None:
        from ..core.db import WorkerNode
        from sqlalchemy import select
        with self.db.session() as s:
            node = s.execute(select(WorkerNode).where(
                WorkerNode.worker_id == worker_id)).scalar_one_or_none()
            if node:
                node.meta = json.dumps(health)
                s.commit()

    def health(self, worker_id: str) -> dict:
        from ..core.db import WorkerNode
        from sqlalchemy import select
        with self.db.session() as s:
            node = s.execute(select(WorkerNode).where(
                WorkerNode.worker_id == worker_id)).scalar_one_or_none()
            if node is None:
                return {}
            try:
                return json.loads(node.meta or "{}")
            except Exception:  # noqa: BLE001
                return {}

    def discover(self) -> list[dict]:
        """Return alive workers (heartbeat within stale window)."""
        return [w for w in self.db.list_workers(self.stale_seconds) if w["alive"]]

    def status(self, worker_id: str) -> dict | None:
        return self.db.get_worker(worker_id)

    def all_status(self) -> list[dict]:
        return self.db.list_workers(self.stale_seconds)

    def load_balance(self) -> str | None:
        """Pick the alive worker with the most free capacity (lowest load ratio)."""
        alive = self.discover()
        if not alive:
            return None
        alive.sort(key=lambda w: (w["load"] / max(w["capacity"], 1), w["load"]))
        return alive[0]["worker_id"]


class ScanLock:
    """Distributed scan lock backed by the Meta table (TTL-based)."""

    def __init__(self, db: Database, ttl_seconds: int = 3600):
        self.db = db
        self.ttl = ttl_seconds

    def _key(self, root: str) -> str:
        return f"lock:scan:{root}"

    def acquire(self, root: str, owner: str = "worker") -> bool:
        """Try to acquire the scan lock. False if another live lock exists."""
        with self.db.session() as s:
            from ..core.db import Meta
            from sqlalchemy import select
            row = s.get(Meta, self._key(root))
            now = datetime.now(timezone.utc)
            if row:
                holder = _parse(row.value)
                if holder and (now - holder).total_seconds() < self.ttl:
                    return False
            if row:
                row.value = _now()
            else:
                s.add(Meta(key=self._key(root), value=_now()))
            s.commit()
            return True

    def release(self, root: str) -> None:
        with self.db.session() as s:
            from ..core.db import Meta
            row = s.get(Meta, self._key(root))
            if row:
                s.delete(row)
                s.commit()

    def holder(self, root: str) -> str | None:
        with self.db.session() as s:
            from ..core.db import Meta
            row = s.get(Meta, self._key(root))
            if not row:
                return None
            ts = _parse(row.value)
            if ts and (datetime.now(timezone.utc) - ts).total_seconds() < self.ttl:
                return row.value
            return None


class ScanCoordinator:
    """Duplicate prevention, timeouts, history, quotas and cancellation."""

    def __init__(self, db: Database, lock: ScanLock | None = None):
        self.db = db
        self.lock = lock or ScanLock(db)

    def start(self, root: str, owner: str = "worker") -> bool:
        """Acquire lock (duplicate prevention). Returns False if already running."""
        return self.lock.acquire(root, owner)

    def finish(self, root: str) -> None:
        self.lock.release(root)
        self.clear_cancel(root)

    def is_running(self, root: str) -> bool:
        return self.lock.holder(root) is not None

    # ---- timeout enforcement ----
    def timed_out(self, root: str, started_at: str, timeout_seconds: int) -> bool:
        ts = _parse(started_at)
        if not ts:
            return False
        return (datetime.now(timezone.utc) - ts).total_seconds() > timeout_seconds

    # ---- execution history ----
    def history(self, status: str | None = None, limit: int = 100) -> list[dict]:
        return self.db.list_jobs(status=status, limit=limit)

    # ---- quotas / org limits ----
    def quota_ok(self, tenant_name: str, max_scans: int) -> bool:
        t = self.db.get_tenant(tenant_name)
        if not t:
            return True
        used = self.db.usage(t["id"]).get("scans", 0.0)
        return used < max_scans

    def record_scan_usage(self, tenant_name: str) -> None:
        t = self.db.get_tenant(tenant_name)
        if t:
            self.db.record_usage(t["id"], "scans", 1.0)

    # ---- cancellation propagation ----
    def request_cancel(self, root: str) -> None:
        with self.db.session() as s:
            from ..core.db import Meta
            row = s.get(Meta, f"cancel:{root}")
            if row:
                row.value = "1"
            else:
                s.add(Meta(key=f"cancel:{root}", value="1"))
            s.commit()

    def is_cancelled(self, root: str) -> bool:
        with self.db.session() as s:
            from ..core.db import Meta
            return s.get(Meta, f"cancel:{root}") is not None

    def clear_cancel(self, root: str) -> None:
        with self.db.session() as s:
            from ..core.db import Meta
            row = s.get(Meta, f"cancel:{root}")
            if row:
                s.delete(row)
                s.commit()