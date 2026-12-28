"""Connect real streaming engines to the buffered scheduler via the shared bus."""

from __future__ import annotations

import asyncio
import shutil
import sys
import time
from pathlib import Path

import pytest

_IN_REPO = Path(__file__).resolve().parent.parent
if str(_IN_REPO) not in sys.path:
    sys.path.insert(0, str(_IN_REPO))

from scanner.engine_ecosystem.contracts import (
    EngineConfig,
    EngineDescriptor,
    EngineType,
    StreamResult,
)
from scanner.engine_ecosystem.engines.testssl_engine import (
    TestsslEngine as _TestsslEngine,
)
from scanner.platform.infra.buffered_scheduler import create_buffered_scheduler
from scanner.platform.infra.engine_stream_bridge import (
    make_engine_handler,
    stream_result_to_events,
)
from scanner.platform.infra.execution_bus import (
    RunRequest,
    RunStatus,
    SchedulerDependencies,
    StreamChunk,
    create_event_bus,
)


def _write_script(tmp_path: Path, name: str, body: str) -> str:
    script = tmp_path / name
    script.write_text(body, encoding="utf-8", newline="\n")
    return script.as_posix()


def _testssl_engine(engine_id: str, script_path: str) -> _TestsslEngine:
    descriptor = EngineDescriptor(
        engine_id=engine_id,
        name="testssl.sh",
        version="test",
        engine_type=EngineType.RECON,
    )
    config = EngineConfig(
        engine_id=engine_id,
        values={
            "testssl_script": script_path,
            "record_to_db": False,
            "testssl_timeout_seconds": 20,
        },
    )
    return _TestsslEngine(descriptor, config)


def test_stream_result_maps_to_status_output_and_finding_events() -> None:
    status_events = stream_result_to_events(
        StreamResult(
            execution_id="r",
            engine_id="e",
            sequence=0,
            kind="status",
            data={"status": "running", "targets_scanned": 0},
        ),
        run_id="r",
        engine_id="e",
        sequence=0,
    )
    assert len(status_events) == 1
    assert isinstance(status_events[0], RunStatus)
    assert status_events[0].data["status"] == "running"

    log_events = stream_result_to_events(
        StreamResult(
            execution_id="r",
            engine_id="e",
            sequence=1,
            kind="log",
            data={"target": "t", "stream": "stdout", "lines": ["a", "b"]},
        ),
        run_id="r",
        engine_id="e",
        sequence=1,
    )
    assert len(log_events) == 2
    assert all(isinstance(e, StreamChunk) for e in log_events)
    assert [e.data["line"] for e in log_events] == ["a", "b"]
    assert [e.data["channel"] for e in log_events] == ["stdout", "stdout"]
    assert [e.sequence for e in log_events] == [1, 2]

    finding_events = stream_result_to_events(
        StreamResult(
            execution_id="r",
            engine_id="e",
            sequence=2,
            kind="finding",
            data={"title": "weak protocol"},
        ),
        run_id="r",
        engine_id="e",
        sequence=3,
    )
    assert len(finding_events) == 1
    assert isinstance(finding_events[0], StreamChunk)
    assert finding_events[0].data["finding"]["title"] == "weak protocol"


def test_real_testssl_engine_streams_through_buffered_scheduler(
    tmp_path: Path,
) -> None:
    if sys.platform == "win32" or (
        shutil.which("bash.exe") is None and shutil.which("bash") is None
    ):
        pytest.skip("bash is not available / .sh scripts need a POSIX host")
    script = _write_script(
        tmp_path,
        "fake_testssl.sh",
        "#!/usr/bin/env bash\n"
        "echo 'Testing protocols'\n"
        "echo 'VULNERABLE: TLS 1.0 supported'\n"
        "echo 'stderr warning' >&2\n"
        "echo 'OK: certificate valid'\n",
    )

    async def _run() -> None:
        bus = create_event_bus()
        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register_engine("testssl", _testssl_engine("testssl", script))
        state = await sched.run(
            RunRequest(
                engine_id="testssl",
                targets=["example.test"],
                run_id="live-testssl",
            )
        )
        assert state.status == "completed"
        events = sched.poll("live-testssl")
        sequences = [e.sequence for e in events]
        assert sequences == list(range(len(events)))

        statuses = [e for e in events if isinstance(e, RunStatus)]
        assert any(s.data.get("lifecycle") == "started" for s in statuses)
        assert any(s.data.get("status") == "running" for s in statuses)
        assert isinstance(events[-1], RunStatus)
        assert events[-1].data.get("lifecycle") == "completed"
        assert events[-1].is_final is True

        chunks = [e for e in events if isinstance(e, StreamChunk)]
        stdout_lines = [
            c.data["line"]
            for c in chunks
            if c.data.get("channel") == "stdout" and "line" in c.data
        ]
        stderr_lines = [
            c.data["line"]
            for c in chunks
            if c.data.get("channel") == "stderr" and "line" in c.data
        ]
        assert "Testing protocols" in stdout_lines
        assert "VULNERABLE: TLS 1.0 supported" in stdout_lines
        assert "OK: certificate valid" in stdout_lines
        assert "stderr warning" in stderr_lines
        assert any(c.data.get("finding") is not None for c in chunks)
        await sched.stop()

    asyncio.run(_run())


def test_streaming_engine_does_not_block_other_runs(tmp_path: Path) -> None:
    if sys.platform == "win32" or (
        shutil.which("bash.exe") is None and shutil.which("bash") is None
    ):
        pytest.skip("bash is not available / .sh scripts need a POSIX host")
    slow_script = _write_script(
        tmp_path,
        "slow_testssl.sh",
        "#!/usr/bin/env bash\n"
        "echo 'slow-line-1'\n"
        "sleep 0.8\n"
        "echo 'slow-line-2'\n",
    )
    fast_script = _write_script(
        tmp_path,
        "fast_testssl.sh",
        "#!/usr/bin/env bash\n"
        "echo 'fast-line'\n",
    )

    async def _run() -> None:
        bus = create_event_bus()
        sched = create_buffered_scheduler(
            SchedulerDependencies(event_bus=bus, concurrency_limit=2)
        )
        sched.register_engine("slow", _testssl_engine("slow", slow_script))
        sched.register_engine("fast", _testssl_engine("fast", fast_script))

        slow_task = asyncio.create_task(
            sched.run(
                RunRequest(
                    engine_id="slow", targets=["t1"], run_id="run-slow"
                )
            )
        )
        # Wait until the slow engine has produced its first output line.
        line_seen = False
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            events = sched.poll("run-slow")
            if any(
                isinstance(e, StreamChunk)
                and e.data.get("line") == "slow-line-1"
                for e in events
            ):
                line_seen = True
                break
            if slow_task.done():
                break
            await asyncio.sleep(0.02)
        assert line_seen, "first slow line was not visible while the run was live"
        assert sched.status("run-slow") == "running"
        early = sched.poll("run-slow")
        assert not any(
            isinstance(e, StreamChunk) and e.data.get("line") == "slow-line-2"
            for e in early
        )

        # A second real engine run completes while the slow run is still busy.
        fast_state = await sched.run(
            RunRequest(engine_id="fast", targets=["t2"], run_id="run-fast")
        )
        assert fast_state.status == "completed"
        assert sched.status("run-slow") == "running"
        fast_events = sched.poll("run-fast")
        assert any(
            isinstance(e, StreamChunk) and e.data.get("line") == "fast-line"
            for e in fast_events
        )

        slow_state = await slow_task
        assert slow_state.status == "completed"
        slow_events = sched.poll("run-slow")
        slow_lines = [
            e.data["line"]
            for e in slow_events
            if isinstance(e, StreamChunk) and "line" in e.data
        ]
        assert slow_lines == ["slow-line-1", "slow-line-2"]
        await sched.stop()

    asyncio.run(_run())


def test_factory_handler_receives_engine_dependencies() -> None:
    class DummyEngine:
        engine_id = "dummy"

        def __init__(self, seen: list):
            self.seen = seen

        async def execute_stream(self, context):
            self.seen.append(context)
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id="dummy",
                sequence=0,
                kind="status",
                data={"status": "completed"},
            )

    async def _run() -> None:
        seen: list = []
        bus = create_event_bus()
        sched = create_buffered_scheduler(SchedulerDependencies(event_bus=bus))
        sched.register("dummy", make_engine_handler(lambda deps: DummyEngine(seen)))
        state = await sched.run(
            RunRequest(engine_id="dummy", targets=["a"], run_id="d1", program_id=7)
        )
        assert state.status == "completed"
        assert len(seen) == 1
        assert seen[0].execution_id == "d1"
        assert seen[0].program_id == 7
        assert seen[0].targets == ["a"]
        await sched.stop()

    asyncio.run(_run())
