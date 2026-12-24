from __future__ import annotations

import threading
import time

from scanner.platform.infra.central_scheduler import TaskScheduler


def test_basic_run():
    sched = TaskScheduler(max_workers=2)
    sched.register("echo", lambda p: {"v": p["x"] + 1})
    t = sched.submit("echo", {"x": 5})
    sched.run()
    assert sched.status_of(t) == "completed"
    assert sched.get(t).result == {"v": 6}
    sched.shutdown()


def test_dependency_ordering():
    sched = TaskScheduler(max_workers=4)
    order = []

    def make(tag):
        def h(p):
            order.append(tag)
            return tag
        return h

    sched.register("a", make("a"))
    sched.register("b", make("b"))
    ta = sched.submit("a", {})
    tb = sched.submit("b", {}, deps=[ta])
    sched.run()
    assert sched.status_of(ta) == "completed"
    assert sched.status_of(tb) == "completed"
    assert order.index("a") < order.index("b")
    sched.shutdown()


def test_failed_dependency_blocks_dependent():
    sched = TaskScheduler(max_workers=2)
    sched.register("fail", lambda p: (_ for _ in ()).throw(ValueError("boom")))
    sched.register("dep", lambda p: "ok")
    tf = sched.submit("fail", {}, max_attempts=1)
    td = sched.submit("dep", {}, deps=[tf])
    sched.run()
    assert sched.status_of(tf) == "failed"
    assert sched.status_of(td) == "blocked"
    sched.shutdown()


def test_cancel_propagates():
    sched = TaskScheduler(max_workers=2)
    sched.register("slow", lambda p: (time.sleep(2), "done")[1])
    sched.register("child", lambda p: "child")
    ts = sched.submit("slow", {})
    tc = sched.submit("child", {}, deps=[ts])
    # cancel before run starts by cancelling task id; run with timeout
    # cancel the slow task
    sched.cancel(ts)
    sched.run(timeout=1)
    assert sched.status_of(ts) == "cancelled"
    assert sched.status_of(tc) == "blocked"
    sched.shutdown()


def test_retry_on_failure():
    counter = {"n": 0}

    def h(p):
        counter["n"] += 1
        if counter["n"] < 3:
            raise RuntimeError("transient")
        return "ok"

    sched = TaskScheduler(max_workers=1)
    sched.register("flaky", h)
    t = sched.submit("flaky", {}, max_attempts=3)
    sched.run()
    assert sched.status_of(t) == "completed"
    assert counter["n"] == 3
    sched.shutdown()


def test_timeout():
    sched = TaskScheduler(max_workers=1)
    sched.register("slow", lambda p: (time.sleep(5), "done")[1])
    t = sched.submit("slow", {}, timeout=0.2, max_attempts=1)
    sched.run()
    assert sched.status_of(t) == "failed"
    assert "timed out" in (sched.get(t).error or "")
    sched.shutdown()


def test_pause_resume():
    sched = TaskScheduler(max_workers=1)
    done = threading.Event()

    def h(p):
        done.set()
        return "ok"

    sched.register("t", h)
    t = sched.submit("t", {})
    sched.pause()
    # run in background thread with short timeout
    import threading as th
    runner = th.Thread(target=lambda: sched.run(timeout=0.3))
    runner.start()
    time.sleep(0.2)
    assert not done.is_set()
    sched.resume()
    runner.join(timeout=2)
    # may need another run after resume; run again
    sched.run(timeout=1)
    assert sched.status_of(t) == "completed"
    sched.shutdown()


def test_events():
    events = []
    sched = TaskScheduler(max_workers=1, on_event=lambda e: events.append(e.type))
    sched.register("e", lambda p: "ok")
    t = sched.submit("e", {})
    sched.run()
    assert "task.submitted" in events
    assert "task.completed" in events
    sched.shutdown()


def test_per_engine_limit():
    # ensure no crash; basic
    sched = TaskScheduler(max_workers=2, per_engine_limits={"e": 1})
    sched.register("e", lambda p: "ok")
    for _ in range(3):
        sched.submit("e", {})
    sched.run()
    s = sched.summary()
    assert s["counts"].get("completed", 0) == 3
    sched.shutdown()


def test_async_handler():
    import asyncio as _a

    async def h(p):
        await _a.sleep(0)
        return {"v": p["x"]}

    sched = TaskScheduler(max_workers=1)
    sched.register("async", h)
    t = sched.submit("async", {"x": 7})
    sched.run()
    assert sched.status_of(t) == "completed"
    assert sched.get(t).result == {"v": 7}
    sched.shutdown()


def test_stress_no_deadlock():
    sched = TaskScheduler(max_workers=8)
    sched.register("w", lambda p: p["x"] * 2)

    ids = []
    for i in range(100):
        ids.append(sched.submit("w", {"x": i}))

    # chain a few dependencies
    for i in range(5):
        d = sched.submit("w", {"x": 1000 + i}, deps=[ids[i]])
        ids.append(d)

    sched.run(watchdog=True)
    s = sched.summary()
    assert s["counts"].get("completed", 0) == len(ids), s
    assert s["counts"].get("failed", 0) == 0
    sched.shutdown()


def test_cancel_stops_run():
    sched = TaskScheduler(max_workers=2)
    started = threading.Event()

    def slow(p):
        started.set()
        time.sleep(5)
        return "done"

    sched.register("slow", slow)
    sched.submit("slow", {}, timeout=10, max_attempts=1)
    import threading as th
    runner = th.Thread(target=lambda: sched.run(watchdog=False))
    runner.start()
    started.wait(timeout=2)
    sched.request_cancel()
    runner.join(timeout=3)
    assert not runner.is_alive()
    s = sched.summary()
    # either cancelled or failed; run stopped
    assert s["counts"].get("completed", 0) == 0
    sched.shutdown()
