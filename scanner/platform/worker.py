"""Distributed scanning worker — claims queued jobs from the DB and runs them."""

from __future__ import annotations

import socket
import time

from ..core.db import Database


class Worker:
    def __init__(self, db: Database, runner, worker_id: str | None = None):
        self.db = db
        self.runner = runner  # async runner(root) -> list[dict]
        self.worker_id = worker_id or socket.gethostname()
        self.processed = 0
        self.failed = 0
        self.last_error: str | None = None
        self.last_run_ts: float | None = None

    def run_once(self) -> bool:
        """Claim and process one queued job. Returns False when queue empty."""
        job = self.db.claim_job(self.worker_id)
        if not job:
            return False
        try:
            import asyncio
            results = asyncio.run(self.runner(job["root"]))
            summary = {"total": len(results),
                       "confirmed": sum(1 for r in results if r["status"] == "vulnerable")}
            self.db.finish_job(job["id"], "done", summary)
            self.processed += 1
            self.last_error = None
        except Exception as exc:  # noqa: BLE001
            self.db.finish_job(job["id"], "failed", {"error": str(exc)})
            self.failed += 1
            self.last_error = str(exc)
        self.last_run_ts = time.time()
        return True

    def run_until_empty(self, max_jobs: int = 1000) -> int:
        processed = 0
        while processed < max_jobs and self.run_once():
            processed += 1
        return processed

    def health(self) -> dict:
        """Return worker health status for monitoring."""
        return {
            "worker_id": self.worker_id,
            "processed": self.processed,
            "failed": self.failed,
            "last_error": self.last_error,
            "last_run_ts": self.last_run_ts,
            "healthy": self.last_error is None,
        }