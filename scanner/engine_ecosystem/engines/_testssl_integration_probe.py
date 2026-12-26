#!/usr/bin/env python
from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from enumerator.scanner.engine_ecosystem.engines.testssl_engine import TestsslEngine
from enumerator.scanner.engine_ecosystem.contracts import EngineDescriptor, EngineConfig, EngineExecutionContext
from enumerator.scanner.core.db import Database

logging.basicConfig(level=logging.INFO)

def make_db(path="testssl_integration.db"):
    return Database(path)

def make_descriptor():
    return EngineDescriptor(
        engine_id="testssl",
        name="testssl.sh",
        version="2.0.0",
        engine_type="recon",
        description="TLS security testing via cygwin/bash streaming.",
        capabilities=(),
        required_config_keys=(),
        optional_config_keys=("testssl_script", "testssl_timeout_seconds", "testssl_color"),
        default_config={},
    )

async def main():
    db = make_db("testssl_integration.db")
    desc = make_descriptor()
    cfg = EngineConfig(engine_id="testssl", values={"testssl_timeout_seconds": 30.0})
    eng = TestsslEngine(desc, cfg, db=db, program_id=1)

    print("install_check:", await eng.install_check())
    print("health:", eng.health_check())

    ctx = EngineExecutionContext(
        execution_id="stream-probe",
        program_id=1,
        targets=["example.com"],
    )

    count = 0
    async for stream in eng.execute_stream(ctx):
        count += 1
        kind = stream.kind
        data = stream.data or {}
        if kind == "status":
            print(f"[{kind}] {data}")
        elif kind == "finding":
            print(f"[{kind}] title={data.get('title')!r} target={data.get('target')!r}")
        elif kind == "log":
            print(f"[{kind}] {data}")
    print("streams emitted:", count)
    print("logs:", eng.get_logs())

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as exc:
        logging.exception("integration probe failed: %s", exc)
