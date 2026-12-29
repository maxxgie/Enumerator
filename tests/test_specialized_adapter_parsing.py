"""Parsing tests for the specialized engine adapters."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from scanner.engine_ecosystem.contracts import (
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineType,
)
from scanner.engine_ecosystem.engines.arjun_engine import ArjunEngine
from scanner.engine_ecosystem.engines.feroxbuster_engine import FeroxbusterEngine
from scanner.engine_ecosystem.engines.gowitness_engine import GowitnessEngine
from scanner.engine_ecosystem.engines.shuffledns_engine import ShufflednsEngine
from scanner.engine_ecosystem.engines.theharvester_engine import TheharvesterEngine
from scanner.engine_ecosystem.engines.vhostscan_engine import VhostscanEngine
from scanner.engine_ecosystem.engines.whatweb_engine import WhatwebEngine


def _descriptor(engine_id):
    return EngineDescriptor(
        engine_id=engine_id,
        name=engine_id.title(),
        version="1.0.0",
        engine_type=EngineType.RECON,
        description="test",
    )


def _ctx(pid, targets):
    return EngineExecutionContext(
        execution_id="test-exec",
        program_id=pid,
        targets=targets,
        scope=None,
    )


def _make(cls, db, pid, eid):
    eng = cls(_descriptor(eid), EngineConfig(engine_id=eid, values={"record_to_db": True, "confidence": 0.75}), db=db, program_id=pid)
    eng._binary_path = "fake-bin"
    return eng


def _stdout_runner(stdout, rc=0, stderr=""):
    async def runner(args, *, stdin_data=None, timeout=None):
        return rc, stdout, stderr

    return runner


def test_shuffledns_parsing(fresh_db, program_id, tmp_path):
    eng = _make(ShufflednsEngine, fresh_db, program_id, "shuffledns")
    out = "dev.example.com\napi.example.com\n"
    eng._run_command = _stdout_runner(out)
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    assert {r["target"] for r in res.raw_results} == {"dev.example.com", "api.example.com"}


def test_vhostscan_parsing(fresh_db, program_id, tmp_path):
    eng = _make(VhostscanEngine, fresh_db, program_id, "vhostscan")
    out = "[#] Found: admin.example.com (code: 200, length: 123, hash: abcdef)\n\t[>] likely.example.com\n"
    eng._run_command = _stdout_runner(out)
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    targets = {r["target"] for r in res.raw_results}
    assert "admin.example.com" in targets
    assert "likely.example.com" in targets


def test_feroxbuster_parsing(fresh_db, program_id, tmp_path):
    eng = _make(FeroxbusterEngine, fresh_db, program_id, "feroxbuster")
    lines = [
        json.dumps({"type": "response", "url": "http://example.com/admin", "status": 200, "content_length": 12, "content_type": "text/html"}),
        json.dumps({"type": "response", "url": "http://example.com/.git", "status": 403, "content_length": 0, "content_type": "text/plain"}),
    ]
    eng._run_command = _stdout_runner("\n".join(lines) + "\n")
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    urls = {r["url"] for r in res.raw_results}
    assert urls == {"http://example.com/admin", "http://example.com/.git"}


def test_gowitness_parsing(fresh_db, program_id, tmp_path):
    eng = _make(GowitnessEngine, fresh_db, program_id, "gowitness")
    lines = [
        json.dumps({"url": "https://example.com", "response_code": 200, "title": "Example", "file_name": "example.png"}),
    ]
    eng._run_command = _stdout_runner("\n".join(lines) + "\n")
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    assert res.raw_results[0]["title"] == "Example"
    assert res.raw_results[0]["screenshot"] == "example.png"


def test_arjun_parsing(fresh_db, program_id, tmp_path):
    eng = _make(ArjunEngine, fresh_db, program_id, "arjun")

    async def runner(args, *, stdin_data=None, timeout=None):
        out_file = args[args.index("-oJ") + 1]
        Path(out_file).write_text(json.dumps({
            "http://example.com/page": {"params": ["id", "debug"], "method": "GET", "headers": {}}
        }), encoding="utf-8")
        return 0, "", ""

    eng._run_command = runner
    res = asyncio.run(eng.execute(_ctx(program_id, ["http://example.com/page"])))
    assert res.status == "completed", res.errors
    assert res.raw_results[0]["parameters"] == ["id", "debug"]


def test_whatweb_parsing(fresh_db, program_id, tmp_path):
    eng = _make(WhatwebEngine, fresh_db, program_id, "whatweb")

    async def runner(args, *, stdin_data=None, timeout=None):
        for a in args:
            if a.startswith("--log-json="):
                out_file = a.split("=", 1)[1]
                Path(out_file).write_text(json.dumps([{
                    "target": "http://example.com",
                    "http_status": 200,
                    "plugins": {"Apache": {}, "PHP": {}},
                }]), encoding="utf-8")
        return 0, "", ""

    eng._run_command = runner
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    techs = res.raw_results[0]["technologies"]
    assert "Apache" in techs and "PHP" in techs


def test_theharvester_parsing(fresh_db, program_id, tmp_path):
    eng = _make(TheharvesterEngine, fresh_db, program_id, "theharvester")

    async def runner(args, *, stdin_data=None, timeout=None):
        base = args[args.index("-f") + 1]
        Path(base + ".json").write_text(json.dumps({
            "hosts": ["sub.example.com:1.2.3.4", "api.example.com"],
            "emails": ["admin@example.com"],
            "ips": ["1.2.3.4"],
        }), encoding="utf-8")
        return 0, "", ""

    eng._run_command = runner
    res = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert res.status == "completed", res.errors
    targets = {r["target"] for r in res.raw_results}
    assert "sub.example.com" in targets
    assert "api.example.com" in targets
    emails = [r.get("email") for r in res.raw_results if r.get("email")]
    assert "admin@example.com" in emails


def test_parse_output_direct():
    from scanner.engine_ecosystem.contracts import EngineConfig, EngineDescriptor, EngineType
    d = EngineDescriptor(engine_id="shuffledns", name="s", version="1", engine_type=EngineType.RECON)
    eng = ShufflednsEngine(d, EngineConfig(engine_id="shuffledns", values={"record_to_db": True, "confidence": 0.75}))
    eng._binary_path = "fake-bin"
    out = "a.example.com\nb.example.com\n"
    res = eng._parse_output(out, ["example.com"])
    assert {r["target"] for r in res} == {"a.example.com", "b.example.com"}
