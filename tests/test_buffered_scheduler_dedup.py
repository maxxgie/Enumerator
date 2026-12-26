"""Deduplication tests for execution bus and buffered scheduler events."""

from __future__ import annotations

import asyncio

from scanner.platform.infra.buffered_scheduler import (
    BufferedEventBuffer,
    create_buffered_scheduler,
)
from scanner.platform.infra.execution_bus import (
    ExecutionEventBus,
    RunRequest,
    RunStatus,
    SchedulerDependencies,
    StreamChunk,
    create_event_bus,
)


def test_bus_ignores_repeated_publish_of_same_event() -> None:
    bus = create_event_bus()
    received = []
    bus.add_listener(received.append)
    event = StreamChunk(
        run_id="r1",
        engine_id="eng",
        sequence=0,
        data={"channel": "stdout", "line": "hello"},
    )
    assert bus.publish(event) is True
    # Same object repeated.
    assert bus.publish(event) is False
    # Equal event built separately (different timestamp) is still a duplicate.
    copy = StreamChunk(
        run_id="r1",
        engine_id="eng",
        sequence=0,
        data={"channel": "stdout", "line": "hello"},
    )
    assert bus.publish(copy) is False
    assert len(received) == 1
    assert bus.dropped_duplicates == 2
    # Same sequence but different data is a new event.
    other = StreamChunk(
        run_id="r1",
        engine_id="eng",
        sequence=0,
        data={"channel": "stdout", "line": "world"},
    )
    assert bus.publish(other) is True
    assert len(received) == 2


def test_bus_dedup_can_be_disabled() -> None:
    bus = ExecutionEventBus(dedup=False)
    received = []
    bus.add_listener(received.append)
    event = RunStatus(
        run_id="r", engine_id="e", sequence=0,
        data={"lifecycle": "started"},
    )
    assert bus.publish(event) is True
    assert bus.publish(event) is True
    assert len(received) == 2


def test_buffer_ignores_duplicate_events_but_keeps_different_data() -> None:
    buf = BufferedEventBuffer(max_events_per_run=10)
    first = StreamChunk(
        run_id="x", engine_id="e", sequence=0,
        data={"channel": "stdout", "line": "one"},
    )
    assert buf.append(first) is not None
    assert buf.append(first) is None
    dup = StreamChunk(
        run_id="x", engine_id="e", sequence=0,
        data={"channel": "stdout", "line": "one"},
    )
    assert buf.append(dup) is None
    different = StreamChunk(
        run_id="x", engine_id="e", sequence=0,
        data={"channel": "stdout", "line": "two"},
    )
    assert buf.append(different) is not None
    events = buf.poll("x")
    assert [e.sequence for e in events] == [0, 1]
    assert [e.data["line"] for e in events] == ["one", "two"]
    assert buf.count("x") == 2
    assert buf.dropped("x") == 2


def test_buffered_scheduler_ignores_duplicate_engine_events() -> None:
    async def _run() -> None:
        bus = create_event_bus()

        async def engine(deps) -> None:
            duplicate = StreamChunk(
                run_id=deps.run_id,
                engine_id="eng",
                sequence=0,
                data={"channel": "stdout", "line": "repeat me"},
            )
            deps.event_bus.publish(duplicate)
            deps.event_bus.publish(duplicate)
            deps.event_bus.publish(StreamChunk(
                run_id=deps.run_id,
                engine_id="eng",
                sequence=0,
                data={"channel": "stdout", "line": "repeat me"},
            ))
            deps.event_bus.publish(StreamChunk(
                run_id=deps.run_id,
                engine_id="eng",
                sequence=1,
                data={"channel": "stdout", "line": "next"},
            ))

        sched = create_buffered_scheduler(
            SchedulerDependencies(event_bus=bus))
        sched.register("eng", engine)
        state = await sched.run(RunRequest(
            engine_id="eng", targets=["a"], run_id="dedup-run"))
        assert state.status == "completed"
        events = sched.poll("dedup-run")
        chunks = [e for e in events if isinstance(e, StreamChunk)]
        assert [c.data["line"] for c in chunks] == ["repeat me", "next"]
        # Protocol start, repeat me, next, lifecycle final.
        assert [e.sequence for e in events] == [0, 1, 2, 3]
        assert events[0].is_lifecycle is True
        assert events[-1].is_final is True
        assert bus.dropped_duplicates == 2
        await sched.stop()

    asyncio.run(_run())
