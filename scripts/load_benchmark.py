"""Load / concurrency benchmark for the persisted task queue.

Spins up a fresh SQLite database, enqueues a batch of tasks across several
queues, then has a pool of worker threads claim/complete them concurrently.
Reports wall time, throughput, and correctness (each task completed exactly
once, no dead letters). Offline and deterministic apart from thread timing.

Usage:
    python scripts/load_benchmark.py [TASKS] [WORKERS]
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.core.db import Database  # noqa: E402


def main() -> int:
    total = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    workers = int(sys.argv[2]) if len(sys.argv) > 2 else 8

    db_path = tempfile.mkdtemp() + "/loadbench.db"
    setup = Database(db_path)
    setup.enable_sqlite_pragmas()
    queues = ["default", "recon", "verify"]
    for i in range(total):
        setup.enqueue_task("probe", {"i": i}, queue=queues[i % len(queues)],
                           priority=50)
    setup.close()

    completed = []
    dead = []
    retries = 0
    lock = threading.Lock()
    claim_lock = threading.Lock()  # SQLite: serialize claim, complete concurrently
    barrier = threading.Barrier(workers)

    def with_retry(fn, *args):
        nonlocal retries
        for _ in range(200):
            try:
                return fn(*args)
            except Exception as exc:  # noqa: BLE001
                if "locked" in str(exc).lower():
                    with lock:
                        retries += 1
                    time.sleep(0.01)
                    continue
                raise
        raise RuntimeError("gave up after lock retries")

    def worker(wid: str) -> None:
        db = Database(db_path)
        db.enable_sqlite_pragmas()
        barrier.wait()
        while True:
            task = None
            with claim_lock:
                for q in queues:
                    task = with_retry(db.claim_task, wid, q)
                    if task is not None:
                        break
            if task is None:
                break
            try:
                with_retry(db.complete_task, task["id"], {"ok": True})
                with lock:
                    completed.append(task["id"])
            except Exception as exc:  # noqa: BLE001
                with_retry(db.fail_task, task["id"], str(exc))
                with lock:
                    dead.append(task["id"])
        db.close()

    threads = [threading.Thread(target=worker, args=(f"w{i}",))
               for i in range(workers)]
    start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - start

    ok = (len(completed) == total and not dead
          and len(set(completed)) == total)
    rate = total / elapsed if elapsed else 0.0
    print(f"tasks={total} workers={workers} queues={len(queues)}")
    print(f"completed={len(completed)} unique={len(set(completed))} "
          f"dead={len(dead)}")
    print(f"elapsed={elapsed:.3f}s throughput={rate:.0f} tasks/s "
          f"lock_retries={retries}")
    print("OK" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())