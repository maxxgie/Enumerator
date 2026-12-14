"""Distributed multi-worker smoke test.

Proves sharding + coordinator registry/rebalance across >1 worker. Uses Redis
when REDIS_URL is set, otherwise in-memory. Simulates a scan per shard.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.platform.infra.distributed import Coordinator, shard_hosts


def main() -> int:
    hosts = [f"h{i}.example.com" for i in range(50)]
    workers = int(os.environ.get("WORKERS", "3"))
    redis_url = os.environ.get("REDIS_URL")
    c = Coordinator(shard_count=workers, redis_url=redis_url)
    parts = c.plan(hosts)
    assert len(parts) == workers, parts
    ids = [f"w{i}" for i in range(workers)]
    for i, wid in enumerate(ids):
        c.register(wid, i, len(parts[i]))
    live = c.live_workers()
    print(f"live_workers={len(live)} redis={'on' if redis_url else 'off'}")
    out = c.rebalance(hosts)
    processed = 0
    for wid, shard in out.items():
        c.heartbeat(wid)
        print(f"{wid}: {len(shard)} hosts (shard {c._workers[wid].shard})")
        processed += len(shard)
    assert processed == len(hosts), (processed, len(hosts))
    assert len(out) == workers
    print(f"OK: {workers} workers covered {processed} hosts")
    return 0


if __name__ == "__main__":
    sys.exit(main())