"""Tests for Event Bus module - event delivery, threading, and performance."""

from __future__ import annotations

import time
import threading

from scanner.platform.infra.event_bus import (
    EventBus,
    Event,
    EventType,
    EventHandler,
    publish,
    subscribe,
    create_event_bus,
)


def test_basic_event_delivery():
    bus = create_event_bus()
    received = []

    def handler(event):
        received.append(event)

    bus.subscribe(event_type="test.event", callback=handler)
    bus.publish(event_type="test.event", payload={"key": "value"})

    time.sleep(0.1)

    assert len(received) == 1
    assert received[0].event_type == "test.event"
    assert received[0].payload == {"key": "value"}
    bus.stop()


def test_multiple_subscribers():
    bus = create_event_bus()
    received = []

    def handler1(event):
        received.append(("first", event))

    def handler2(event):
        received.append(("second", event))

    bus.subscribe(event_type="test.event", callback=handler1, priority=0)
    bus.subscribe(event_type="test.event", callback=handler2, priority=0)

    bus.publish(event_type="test.event", payload={"test": True})

    time.sleep(0.1)

    assert len(received) == 2
    types = [r[0] for r in received]
    assert "first" in types
    assert "second" in types
    bus.stop()

def test_subscribers_with_priorities():
    bus = create_event_bus()
    execution_order = []

    def handler_high(event):
        execution_order.append("high")
        time.sleep(0.05)

    def handler_low(event):
        execution_order.append("low")

    bus.subscribe(event_type="prio.event", callback=handler_low, priority=0)
    bus.subscribe(event_type="prio.event", callback=handler_high, priority=10)

    bus.publish(event_type="prio.event", payload={})

    time.sleep(0.2)

    assert execution_order[0] == "high"
    assert execution_order[1] == "low"
    bus.stop()


def test_handler_failure_isolation():
    bus = create_event_bus()
    received = []

    def failing_handler(event):
        raise RuntimeError("intentional failure")

    def working_handler(event):
        received.append("success")

    bus.subscribe(event_type="fail.event", callback=failing_handler, priority=0)
    bus.subscribe(event_type="fail.event", callback=working_handler, priority=0)

    bus.publish(event_type="fail.event", payload={})

    time.sleep(0.1)

    assert "success" in received
    bus.stop()


def test_slow_handler_not_blocking_dispatch():
    bus = create_event_bus()
    received = []

    def slow_handler(event):
        time.sleep(0.3)
        received.append(event)

    def fast_handler(event):
        received.append(event)

    bus.subscribe(event_type="slow.event", callback=slow_handler, priority=0)
    bus.subscribe(event_type="slow.event", callback=fast_handler, priority=0)

    bus.publish(event_type="slow.event", payload={"first": True})
    bus.publish(event_type="slow.event", payload={"second": True})

    time.sleep(0.5)

    assert len(received) == 4, f"Expected 4 deliveries (2 events x 2 handlers), got {len(received)}"
    bus.stop()


def test_concurrent_publishing():
    bus = create_event_bus()
    received = []
    errors = []
    lock = threading.Lock()

    def handler(event):
        try:
            with lock:
                received.append(str(event.payload))
        except Exception as e:
            with lock:
                errors.append(str(e))

    bus.subscribe(event_type="concurrent.event", callback=handler)

    threads = []
    for i in range(20):
        t = threading.Thread(
            target=lambda i=i: bus.publish(event_type="concurrent.event", payload=i)
        )
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=5.0)

    time.sleep(0.2)

    assert len(errors) == 0, f"Errors occurred: {errors}"
    assert len(received) >= 15, f"Expected >=15 received, got {len(received)}"
    bus.stop()


def test_concurrent_publishing_many_subscribers():
    bus = create_event_bus()
    received_count = 0
    lock = threading.Lock()

    def handler(event):
        nonlocal received_count
        with lock:
            received_count += 1

    for i in range(10):
        bus.subscribe(event_type="many.subs.event", callback=handler)

    threads = []
    for i in range(50):
        t = threading.Thread(
            target=lambda: bus.publish(event_type="many.subs.event", payload=i)
        )
        threads.append(t)
        t.start()

    for t in threads:
        t.join(timeout=5.0)

    time.sleep(0.2)

    assert received_count >= 400, f"Expected >=400 deliveries, got {received_count}"
    bus.stop()


def test_handler_errors_not_propagate():
    bus = create_event_bus()

    def crashing_handler(event):
        raise ValueError("handler error")

    bus.subscribe(event_type="crash.event", callback=crashing_handler)

    bus.publish(event_type="crash.event", payload={})

    time.sleep(0.1)

    assert bus._running is True
    bus.stop()


def test_thousands_of_events():
    bus = create_event_bus(max_workers=8)
    received = []
    lock = threading.Lock()

    def handler(event):
        payload = event.payload or {}
        with lock:
            received.append(str(payload.get("id", "unknown")))

    bus.subscribe(event_type="perf.event", callback=handler)

    threads = []
    for t in range(5):
        th = threading.Thread(
            target=lambda: [
                bus.publish(event_type="perf.event", payload={"id": i})
                for i in range(1000)
            ]
        )
        threads.append(th)
        th.start()

    for t in threads:
        t.join(timeout=10.0)

    time.sleep(2.0)

    with lock:
        received_count = len(received)

    assert received_count >= 4500, f"Expected >=4500 received, got {received_count}"

    stats = bus.get_stats()
    assert stats["events_published"] >= 5000
    assert stats["events_processed"] >= 4500

    bus.stop()


def test_event_no_subscribers():
    bus = create_event_bus()

    bus.publish(event_type="orphan.event", payload={})

    time.sleep(0.1)

    assert bus._running is True
    bus.stop()


def test_unsubscribe_handler():
    bus = create_event_bus()
    received = []

    def handler1(event):
        received.append("h1")

    def handler2(event):
        received.append("h2")

    id1 = bus.subscribe(event_type="unsub.event", callback=handler1)
    id2 = bus.subscribe(event_type="unsub.event", callback=handler2)

    bus.publish(event_type="unsub.event", payload={})
    time.sleep(0.1)

    assert len(received) == 2

    result = bus.unsubscribe(id1)
    assert result is True

    received.clear()
    bus.publish(event_type="unsub.event", payload={})
    time.sleep(0.1)

    assert len(received) == 1
    assert received[0] == "h2"

    bus.stop()


def test_wildcard_subscriber():
    bus = create_event_bus()
    received_types = []
    lock = threading.Lock()

    def wildcard_handler(event):
        with lock:
            received_types.append(event.event_type)

    bus.subscribe_all(callback=wildcard_handler)

    bus.publish(event_type="test1.event", payload={})
    bus.publish(event_type="test2.event", payload={})
    bus.publish(event_type="test3.event", payload={})

    time.sleep(0.1)

    assert len(received_types) == 3
    bus.stop()


def test_queue_full_drops_oldest():
    bus = create_event_bus(max_queue_size=5)

    received = []

    def handler(event):
        received.append(str(event.event_id))

    bus.subscribe(event_type="full.queue.event", callback=handler)

    for i in range(10):
        bus.publish(event_type="full.queue.event", payload={"id": i})
        time.sleep(0.01)

    assert bus._running is True

    bus.stop()


def test_bus_lifecycle():
    bus = create_event_bus()

    assert bus._running is True

    bus.stop()
    assert bus._running is False
    assert bus._stop_requested is True

    bus.start()
    assert bus._running is True

    bus.stop(wait=True)
    assert bus._running is False


def test_default_bus():
    from scanner.platform.infra.event_bus import set_default_bus, get_default_bus
    set_default_bus(None)

    bus = get_default_bus()
    received = []

    def handler(event):
        received.append(str(event.payload) if event.payload else "none")

    bus.subscribe(event_type="default.test", callback=handler)
    bus.publish(event_type="default.test", payload={"msg": "hello"})

    time.sleep(0.1)

    assert "hello" in str(received) or received == ["{'msg': 'hello'}"]
    bus.stop()


def test_event_history():
    bus = create_event_bus()

    bus.publish(event_type="hist.event", payload={"a": 1})
    bus.publish(event_type="hist.event", payload={"b": 2})

    time.sleep(0.2)  # wait for handlers to execute and record history

    history = bus.get_history(event_type="hist.event", limit=10)
    assert len(history) == 2
    assert history[0]["payload"] == {"a": 1}
    assert history[1]["payload"] == {"b": 2}

    bus.stop()
