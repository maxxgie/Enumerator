"""Tests for the buffered scheduler built on the execution event bus."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

_IN_REPO = Path(__file__).resolve().parent.parent
if str(_IN_REPO) not in sys.path:
    sys.path.insert(0, str(_IN_REPO))

from scanner.platform.infra.buffered_scheduler import (
    BufferedEventBuffer,
    create_buffered_scheduler,
)
from scanner.platform.infra.execution_bus import (
    ExecutionEvent,
    RunRequest,
    RunStatus,
    SchedulerDependencies,
    StreamChunk,
    create_event_bus,
)


def _make_engine(emitted_counts: list[str] | None = None):
    async def engine(deps) -> None:
        if emitted_counts is not None:
            emitted_counts.append(deps.run_id)
        seq = 0
        for target in deps.targets:
            deps.event_bus.publish(
                StreamChunk(
                    run_id=deps.run_id,
                    engine_id="eng",
                    sequence=seq,
                    data={"channel": "stdout", "target": target},
                )
            )
            seq += 1
            await asyncio.sleep(0)

    return engine


def test_buffered_scheduler_buffers_events_in_order() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("eng", _make_engine())
        req = RunRequest(engine_id="eng", targets=["a", "b", "c"], run_id="r1")
        state = await sched.run(req)

        assert state.status == "completed"
        events = sched.poll("r1")
        chunks = [e for e in events if isinstance(e, StreamChunk)]
        assert [c.data["target"] for c in chunks] == ["a", "b", "c"]
        # Canonical buffer sequence: start lifecycle, three chunks, final.
        assert [e.sequence for e in events] == [0, 1, 2, 3, 4]
        assert events[0].data["lifecycle"] == "started"
        final = events[-1]
        assert isinstance(final, RunStatus)
        assert final.is_final is True
        assert final.sequence == 4
        assert sched.status("r1") == "completed"
        await sched.stop()

    asyncio.run(_run())


def test_poll_since_sequence_is_incremental() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("eng", _make_engine())
        await sched.run(
            RunRequest(engine_id="eng", targets=["a", "b"], run_id="r2")
        )
        all_events = sched.poll("r2")
        after = sched.poll("r2", since_sequence=all_events[1].sequence)
        assert [e.sequence for e in after] == [e.sequence for e in all_events[2:]]
        await sched.stop()

    asyncio.run(_run())


def test_run_many_respects_concurrency_limit() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        active = 0
        peak = 0

        async def engine(deps) -> None:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
            active -= 1

        sched = create_buffered_scheduler(
            SchedulerDependencies(event_bus=bus, concurrency_limit=2)
        )
        sched.register("eng", engine)
        reqs = [
            RunRequest(engine_id="eng", targets=["a"], run_id=f"c{i}")
            for i in range(5)
        ]
        states = await sched.run_many(reqs)
        assert len(states) == 5
        assert all(s.status == "completed" for s in states.values())
        assert peak <= 2
        await sched.stop()

    asyncio.run(_run())


def test_run_many_honours_dependencies() -> None:
    async def _run() -> None:
        bus = create_event_bus()
        order: list[str] = []

        async def engine(deps) -> None:
            order.append(deps.run_id)
            await asyncio.sleep(0.01)

        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("eng", engine)
        reqs = [
            RunRequest(engine_id="eng", targets=["a"], run_id="base"),
            RunRequest(
                engine_id="eng",
                targets=["a"],
                run_id="child",
                depends_on=["base"],
            ),
        ]
        states = await sched.run_many(reqs)
        assert order == ["base", "child"]
        assert states["child"].status == "completed"
        await sched.stop()

    asyncio.run(_run())


def test_failed_engine_marks_run_failed_and_emits_final_status() -> None:
    async def _run() -> None:
        bus = create_event_bus()

        async def failing(deps) -> None:
            raise RuntimeError("boom")

        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("bad", failing)
        state = await sched.run(
            RunRequest(engine_id="bad", targets=["a"], run_id="fail")
        )
        assert state.status == "failed"
        assert state.error == "boom"
        events = sched.poll("fail")
        final = events[-1]
        assert isinstance(final, RunStatus)
        assert final.is_final is True
        assert final.data["lifecycle"] == "failed"
        await sched.stop()

    asyncio.run(_run())


def test_buffer_caps_and_assigns_canonical_sequence() -> None:
    buf = BufferedEventBuffer(max_events_per_run=2)
    for seq in (3, 1, 2):
        buf.append(
            ExecutionEvent(
                run_id="x", engine_id="e", sequence=seq, data={"seq": seq}
            )
        )
    events = buf.poll("x")
    assert [e.sequence for e in events] == [1, 2]
    assert [e.data["seq"] for e in events] == [1, 2]
    assert buf.count("x") == 2


def test_lifecycle_and_engine_sequences_do_not_collide() -> None:
    async def _run() -> None:
        bus = create_event_bus()

        async def engine(deps) -> None:
            # Handler uses its own sequence numbers starting at 0, which
            # would collide with lifecycle sequences without the buffer.
            for i in range(3):
                deps.event_bus.publish(
                    StreamChunk(
                        run_id=deps.run_id,
                        engine_id="eng",
                        sequence=0,
                        data={"channel": "stdout", "index": i},
                    )
                )
            await asyncio.sleep(0)

        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("eng", engine)
        await sched.run(
            RunRequest(engine_id="eng", targets=["a"], run_id="collide")
        )
        events = sched.poll("collide")
        sequences = [e.sequence for e in events]
        assert sequences == [0, 1, 2, 3, 4]
        assert len(set(sequences)) == len(sequences)
        assert isinstance(events[-1], RunStatus)
        assert events[-1].is_final is True
        assert events[-1].sequence == max(sequences)
        assert [e.data["index"] for e in events[1:4]] == [0, 1, 2]
        await sched.stop()

    asyncio.run(_run())
