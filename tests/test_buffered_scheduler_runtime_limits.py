import asyncio

import pytest

from scanner.platform.infra.buffered_scheduler import (
    BufferedScheduler,
    SchedulerDependencies,
    create_buffered_scheduler,
)
from scanner.platform.infra.execution_bus import ExecutionEventBus, RunRequest


def _make_scheduler(concurrency_limit=1, per_engine_limits=None):
    deps = SchedulerDependencies(
        event_bus=ExecutionEventBus(),
        concurrency_limit=concurrency_limit,
        per_engine_limits=per_engine_limits or {},
    )
    return create_buffered_scheduler(deps=deps)


async def _handler(deps):
    await asyncio.sleep(0.2)
    return "ok"


def test_update_global_limit_at_runtime():
    sched = _make_scheduler(concurrency_limit=1)
    sched.register("eng", _handler)

    async def main():
        await sched.start()
        r1 = asyncio.ensure_future(sched.run(RunRequest(
            engine_id="eng", targets=["t1"], run_id="r1")))
        await asyncio.sleep(0.05)
        sched.update_limits(concurrency_limit=2)
        assert sched._global_limit == 2
        r2 = asyncio.ensure_future(sched.run(RunRequest(
            engine_id="eng", targets=["t2"], run_id="r2")))
        results = await asyncio.gather(r1, r2)
        assert all(s.status == "completed" for s in results)
        await sched.stop()

    asyncio.run(main())


def test_update_per_engine_limit_at_runtime():
    sched = _make_scheduler(concurrency_limit=2, per_engine_limits={"eng": 1})
    sched.register("eng", _handler)

    async def main():
        await sched.start()
        r1 = asyncio.ensure_future(sched.run(RunRequest(
            engine_id="eng", targets=["t1"], run_id="r1")))
        await asyncio.sleep(0.05)
        sched.update_limits(per_engine_limits={"eng": 2})
        assert sched._per_engine_limits.get("eng") == 2
        r2 = asyncio.ensure_future(sched.run(RunRequest(
            engine_id="eng", targets=["t2"], run_id="r2")))
        results = await asyncio.gather(r1, r2)
        assert all(s.status == "completed" for s in results)
        await sched.stop()

    asyncio.run(main())


def test_metrics_exposed():
    sched = _make_scheduler(concurrency_limit=1)
    sched.register("eng", _handler)

    async def main():
        await sched.start()
        await sched.run(RunRequest(engine_id="eng", targets=["t1"], run_id="r1"))
        m = sched.metrics()
        assert "avg_queue_wait_seconds" in m
        assert "active_runs" in m
        assert "queue_depth" in m
        assert "duplicates_dropped" in m
        assert m["queue_depth"] == 0
        assert m["active_runs"] == 0
        await sched.stop()

    asyncio.run(main())


def test_update_limits_recomputes_global():
    sched = _make_scheduler(concurrency_limit=1, per_engine_limits={"eng": 5})
    assert sched._global_limit == 5
    sched.update_limits(concurrency_limit=2, per_engine_limits={})
    assert sched._global_limit == 2
    assert sched._per_engine_limits == {}


def test_runtime_limit_change_affects_admission():
    sched = _make_scheduler(concurrency_limit=1)
    sched.register("eng", _handler)

    async def main():
        await sched.start()
        # Lower effective limit to block
        sched.update_limits(concurrency_limit=1)
        # With limit 1, two concurrent runs should serialize; both complete
        results = await asyncio.gather(
            sched.run(RunRequest(engine_id="eng", targets=["t1"], run_id="r1")),
            sched.run(RunRequest(engine_id="eng", targets=["t2"], run_id="r2")),
        )
        assert all(s.status == "completed" for s in results)
        await sched.stop()

    asyncio.run(main())
