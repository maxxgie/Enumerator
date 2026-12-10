"""Distributed task runner with heartbeat/lease enforcement.

Executes queued tasks from the shared ``tasks`` table: each task is
claimed atomically (``Database.claim_task``), leased to this worker,
and periodically heartbeated while its handler runs. Expired leases
are reclaimed back to the queue (or dead-lettered when attempts are
exhausted) via ``Database.reclaim_stale_tasks``. If a lease is lost
mid-run (the task was reclaimed or taken by another worker), the
result is discarded instead of being recorded as a completion.

Cross-process claim/lease safety requires PostgreSQL — SQLite is a
single-writer store and cannot coordinate competing workers. The
runner therefore refuses to start on a non-Postgres database unless
explicitly overridden (``require_postgres=False``, for tests and
single-node local runs).
"""

from __future__ import annotations

import os
import socket
import threading
import time

from ...core.db import Database

__all__ = ["DistributedRunner", "echo_handler"]


def echo_handler(task: dict) -> dict:
    """Trivial handler: echoes the task name and payload back."""
    return {"handled": task.get("name"),
            "payload": task.get("payload") or {}}


class DistributedRunner:
    def __init__(self, db: Database, worker_id: str | None = None,
                 queue: str = "default", lease_seconds: int = 300,
                 heartbeat_seconds: float = 30.0,
                 handlers: dict | None = None,
                 require_postgres: bool = True):
        self.db = db
        self.worker_id = (worker_id
                          or f"{socket.gethostname()}-{os.getpid()}")
        self.queue = queue
        self.lease_seconds = max(1, int(lease_seconds))
        self.heartbeat_seconds = max(0.05, float(heartbeat_seconds))
        self.handlers: dict = dict(handlers or {})
        self.require_postgres = require_postgres
        self.postgres = db.is_postgres()
        if require_postgres and not self.postgres:
            raise RuntimeError(
                "DistributedRunner requires PostgreSQL for safe "
                "cross-process task claiming and lease enforcement; "
                "this database is not PostgreSQL. Use "
                "require_postgres=False only for single-node local runs.")
        self.processed = 0
        self.failed = 0
        self.lost = 0
        self.reclaimed = 0
        self.last_error: str | None = None
        self._registered = False

    # -- registration ---------------------------------------------------
    def _ensure_registered(self) -> None:
        if not self._registered:
            self.db.register_worker(self.worker_id, socket.gethostname())
            self._registered = True

    def register_handler(self, name: str, handler) -> None:
        self.handlers[name] = handler

    def register_echo_handler(self, *names: str) -> None:
        for name in names or ("echo",):
            self.handlers[name] = echo_handler

    # -- lease maintenance ----------------------------------------------
    def reclaim_stale(self, dry_run: bool = False) -> int:
        n = self.db.reclaim_stale_tasks(self.lease_seconds, self.queue,
                                        dry_run=dry_run)
        if not dry_run:
            self.reclaimed += n
        return n

    def _heartbeat_loop(self, task_id: int, stop: threading.Event) -> None:
        interval = min(self.heartbeat_seconds, self.lease_seconds / 3.0)
        interval = max(0.05, interval)
        while not stop.wait(interval):
            try:
                self.db.heartbeat_worker(self.worker_id, status="busy",
                                         load=1)
                self.db.heartbeat_task(task_id, self.worker_id)
            except Exception:
                pass  # transient DB hiccup; lease check at completion

    # -- execution --------------------------------------------------------
    def run_once(self) -> bool:
        """Reclaim stale leases, claim one task and execute it.

        Returns False when the queue has no claimable task."""
        self._ensure_registered()
        self.reclaim_stale()
        task = self.db.claim_task(self.worker_id, self.queue)
        if not task:
            self.db.heartbeat_worker(self.worker_id, status="idle", load=0)
            return False
        handler = self.handlers.get(task["name"])
        stop = threading.Event()
        thread = threading.Thread(
            target=self._heartbeat_loop, args=(task["id"], stop),
            daemon=True)
        thread.start()
        try:
            if handler is None:
                raise LookupError(
                    f"no handler registered for task {task['name']!r}")
            result = handler(task)
        except Exception as exc:
            stop.set()
            thread.join(timeout=2)
            self.db.fail_task(task["id"], str(exc), retry=True)
            self.failed += 1
            self.last_error = str(exc)
            return True
        stop.set()
        thread.join(timeout=2)
        if not self.db.heartbeat_task(task["id"], self.worker_id):
            # Lease lost mid-run: another worker owns (or finished) the
            # task. Discard our result rather than clobber theirs.
            self.lost += 1
            self.last_error = f"lease lost for task {task['id']}"
            return True
        self.db.complete_task(
            task["id"],
            result if isinstance(result, dict) else {"result": result})
        self.processed += 1
        self.last_error = None
        return True

    def run_until_empty(self, max_tasks: int = 1000) -> int:
        done = 0
        while done < max_tasks and self.run_once():
            done += 1
        return done

    def run_forever(self, max_tasks: int | None = None,
                    poll_seconds: float = 1.0) -> int:
        done = 0
        while max_tasks is None or done < max_tasks:
            if self.run_once():
                done += 1
            else:
                time.sleep(max(0.05, poll_seconds))
        return done

    def health(self) -> dict:
        return {"worker_id": self.worker_id,
                "queue": self.queue,
                "postgres": self.postgres,
                "lease_seconds": self.lease_seconds,
                "handlers": sorted(self.handlers),
                "processed": self.processed,
                "failed": self.failed,
                "lost": self.lost,
                "reclaimed": self.reclaimed,
                "last_error": self.last_error,
                "task_stats": self.db.task_stats()}
