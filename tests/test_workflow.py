"""Tests for the modular workflow engine."""

import asyncio
import tempfile

from scanner.core.db import Database
from scanner.workflow import ModuleSpec, WorkflowEngine, module_names


def _db():
    db = Database(tempfile.mkdtemp() + "/wf.db")
    pid = db.create_program("p")
    return db, pid


def test_workflow_registry_and_dependencies():
    assert "recon" in module_names()
    assert "takeover" in module_names()


def test_workflow_engine_skip_force_and_dependencies():
    db, pid = _db()
    calls = []

    async def a(ctx):
        calls.append("a")
        return {"a": 1}

    async def b(ctx):
        calls.append("b")
        return {"b": 2}

    modules = [ModuleSpec("a", "a", [], a),
               ModuleSpec("b", "b", ["a"], b)]
    engine = WorkflowEngine(modules, db, pid, "example.com")
    first = asyncio.run(engine.run(["b"]))
    assert [r.status for r in first] == ["completed", "completed"]
    assert calls == ["a", "b"]
    second = asyncio.run(engine.run(["b"]))
    assert [r.status for r in second] == ["skipped", "skipped"]
    assert calls == ["a", "b"]
    engine.force = True
    third = asyncio.run(engine.run(["b"]))
    assert [r.status for r in third] == ["completed", "completed"]
    assert calls == ["a", "b", "a", "b"]
    assert engine.status()[0]["module"] == "a"
    db.close()


def test_workflow_engine_failure_is_recorded():
    db, pid = _db()

    async def bad(ctx):
        raise RuntimeError("boom")

    engine = WorkflowEngine([ModuleSpec("bad", "bad", [], bad)], db, pid, "x")
    result = asyncio.run(engine.run(["bad"]))[0]
    assert result.status == "failed" and "boom" in result.error
    assert db.workflow_get(pid, "x", "bad")["status"] == "failed"
    db.close()