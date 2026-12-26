"""Per-engine concurrency limits and queueing tests for BufferedScheduler."""

from __future__ import annotations

import asyncio

from scanner.platform.infra.buffered_scheduler import create_buffered_scheduler
from scanner.platform.infra.execution_bus import (
    RunRequest,
    RunStatus,
    SchedulerDependencies,
    StreamChunk,
    create_event_bus,
)


def test_per_engine_limit_queues_runs_until_a_slot_opens() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        gate = asyncio.Event()
        started: list[str] = []
        active = 0
        max_active = 0

        async def slow(deps) -> dict:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            started.append(deps.run_id)
            bus.publish(StreamChunk(
                run_id=deps.run_id, engine_id="slow", sequence=0,
                data={"channel": "stdout", "line": deps.run_id}))
            try:
                if deps.run_id == "s1":
                    await gate.wait()
                return {"ok": True}
            finally:
                active -= 1

        sched = create_buffered_scheduler(SchedulerDependencies(
            event_bus=bus,
            concurrency_limit=5,
            per_engine_limits={"slow": 1},
        ))
        sched.register("slow", slow)
        s1 = asyncio.create_task(sched.run(RunRequest(
            engine_id="slow", targets=["a"], run_id="s1")))
        for _ in range(50):
            if sched.active_count("slow") == 1:
                break
            await asyncio.sleep(0.01)
        assert sched.active_count("slow") == 1

        s2 = asyncio.create_task(sched.run(RunRequest(
            engine_id="slow", targets=["a"], run_id="s2")))
        for _ in range(50):
            if sched.queued_count("slow") == 1:
                break
            await asyncio.sleep(0.01)
        assert sched.queued_count("slow") == 1
        assert sched.status("s2") == "queued"
        # A queued run has not emitted any event yet.
        assert sched.poll("s2") == []

        gate.set()
        await asyncio.gather(s1, s2)
        assert max_active == 1
        assert started == ["s1", "s2"]
        assert sched.queued_count() == 0
        assert sched.active_count() == 0
        events = sched.poll("s2")
        assert events[0].is_lifecycle is True
        assert isinstance(events[-1], RunStatus) and events[-1].is_final
        assert sched.status("s1") == "completed"
        assert sched.status("s2") == "completed"
        await sched.stop()

    asyncio.run(_run())


def test_global_and_per_engine_limits_under_load() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        active_total = 0
        max_total = 0
        active_by: dict[str, int] = {"a": 0, "b": 0}
        max_by: dict[str, int] = {"a": 0, "b": 0}

        def make_handler(engine_id: str):
            async def handler(deps) -> dict:
                nonlocal active_total, max_total
                active_total += 1
                max_total = max(max_total, active_total)
                active_by[engine_id] += 1
                max_by[engine_id] = max(max_by[engine_id],
                                        active_by[engine_id])
                try:
                    bus.publish(StreamChunk(
                        run_id=deps.run_id, engine_id=engine_id, sequence=0,
                        data={"channel": "stdout", "line": deps.run_id}))
                    await asyncio.sleep(0.02)
                    return {"ok": True}
                finally:
                    active_by[engine_id] -= 1
                    active_total -= 1

            return handler

        sched = create_buffered_scheduler(SchedulerDependencies(
            event_bus=bus,
            concurrency_limit=3,
            per_engine_limits={"a": 1, "b": 2},
        ))
        sched.register("a", make_handler("a"))
        sched.register("b", make_handler("b"))
        reqs = [
            RunRequest(engine_id="a", targets=["t"], run_id=f"a{i}")
            for i in range(3)
        ] + [
            RunRequest(engine_id="b", targets=["t"], run_id=f"b{i}")
            for i in range(4)
        ]
        states = await sched.run_many(reqs)
        assert all(s.status == "completed" for s in states.values())
        assert max_by["a"] <= 1
        assert max_by["b"] <= 2
        assert max_total <= 3
        assert max_by["a"] == 1
        assert max_by["b"] == 2
        assert sched.queued_count() == 0
        await sched.stop()

    asyncio.run(_run())


def test_other_engine_is_not_starved_by_queued_runs() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        gate = asyncio.Event()
        order: list[str] = []

        async def handler(deps) -> None:
            order.append(deps.run_id)
            if deps.run_id == "a1":
                await gate.wait()

        sched = create_buffered_scheduler(SchedulerDependencies(
            event_bus=bus,
            concurrency_limit=1,
            per_engine_limits={"a": 1, "b": 1},
        ))
        sched.register("a", handler)
        sched.register("b", handler)
        a1 = asyncio.create_task(sched.run(RunRequest(
            engine_id="a", targets=["t"], run_id="a1")))
        for _ in range(50):
            if sched.active_count("a") == 1:
                break
            await asyncio.sleep(0.01)
        a2 = asyncio.create_task(sched.run(RunRequest(
            engine_id="a", targets=["t"], run_id="a2")))
        a3 = asyncio.create_task(sched.run(RunRequest(
            engine_id="a", targets=["t"], run_id="a3")))
        b1 = asyncio.create_task(sched.run(RunRequest(
            engine_id="b", targets=["t"], run_id="b1")))
        for _ in range(50):
            if sched.queued_count() == 3:
                break
            await asyncio.sleep(0.01)
        gate.set()
        await asyncio.gather(a1, a2, a3, b1)
        # After a1 releases, the waiting engine b gets the next slot.
        assert order[0] == "a1"
        assert order[1] == "b1"
        assert sorted(order) == ["a1", "a2", "a3", "b1"]
        await sched.stop()

    asyncio.run(_run())


def test_buffer_bounds_and_dedup_under_concurrent_load() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        active = 0
        max_active = 0

        async def handler(deps) -> dict:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                for i in range(30):
                    event = StreamChunk(
                        run_id=deps.run_id, engine_id="load", sequence=i,
                        data={"channel": "stdout",
                              "line": f"{deps.run_id}-{i}"})
                    bus.publish(event)
                    if i == 0:
                        # Repeated publish of the same event must be ignored.
                        bus.publish(event)
                return {"run": deps.run_id}
            finally:
                active -= 1

        sched = create_buffered_scheduler(SchedulerDependencies(
            event_bus=bus,
            concurrency_limit=4,
            per_engine_limits={"load": 2},
            max_buffered_events_per_run=8,
        ))
        sched.register("load", handler)
        reqs = [RunRequest(engine_id="load", targets=["t"], run_id=f"r{i}")
                for i in range(6)]
        states = await sched.run_many(reqs)
        await sched.stop()

        assert all(s.status == "completed" for s in states.values())
        assert max_active <= 2
        assert bus.dropped_duplicates == 6
        for i in range(6):
            rid = f"r{i}"
            events = sched.poll(rid)
            assert len(events) == 8
            assert [e.sequence for e in events] == list(range(24, 32))
            assert isinstance(events[-1], RunStatus)
            assert events[-1].is_final is True
            for event in events[:-1]:
                assert event.run_id == rid
                assert str(event.data["line"]).startswith(rid + "-")
            assert sched.buffer.count(rid) == 8
            # Dedup happened on the bus before the buffer saw duplicates.
            assert sched.buffer.dropped(rid) == 0

    asyncio.run(_run())
