"""Tests for the six new external engine adapters."""

from __future__ import annotations

import asyncio
from unittest import mock

from scanner.core.db import Database
from scanner.engine_ecosystem.contracts import (
    EngineDescriptor,
    EngineExecutionContext,
    EngineType,
)
from scanner.engine_ecosystem.engines.alterx_engine import AlterxEngine
from scanner.engine_ecosystem.engines.cloud_fingerprint_engine import (
    CloudFingerprintEngine,
)
from scanner.engine_ecosystem.engines.dnsgen_engine import DnsgenEngine
from scanner.engine_ecosystem.engines.puredns_engine import PurednsEngine
from scanner.engine_ecosystem.engines.testssl_engine import TestsslEngine
from scanner.engine_ecosystem.engines.tlsx_engine import TlsxEngine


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


def _make(cls, db, pid, eid, attr="_binary_path"):
    eng = cls(_descriptor(eid), db=db, program_id=pid)
    setattr(eng, attr, "fake-bin")
    return eng


def test_tlsx(fresh_db, program_id):
    eng = _make(TlsxEngine, fresh_db, program_id, "tlsx", "_tlsx_binary_path")
    fake = [{"target": "example.com", "source_engine": "tlsx",
             "discovery_method": "tls_certificate", "result_id": "r1"}]
    with mock.patch.object(eng, "_run_tlsx", return_value=fake):
        r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 1
    assert r.raw_results[0]["source_engine"] == "tlsx"
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "tlsx" for s in srcs)


def test_testssl(fresh_db, program_id):
    from scanner.engine_ecosystem.contracts import StreamResult
    eng = _make(TestsslEngine, fresh_db, program_id, "testssl")
    fake = [{"target": "example.com", "source_engine": "testssl",
             "discovery_method": "tls_security_test", "result_id": "r1"}]

    async def _fake_stream(context, targets):
        yield StreamResult(
            execution_id=context.execution_id,
            engine_id="testssl",
            sequence=1,
            kind="finding",
            data=fake[0],
        )
        yield StreamResult(
            execution_id=context.execution_id,
            engine_id="testssl",
            sequence=2,
            kind="status",
            data={"final": True, "targets_scanned": 1},
        )

    eng._run_targets_stream = lambda context, targets: _fake_stream(context, targets)
    r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 1
    assert r.raw_results[0]["source_engine"] == "testssl"
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "testssl" for s in srcs)


def test_alterx(fresh_db, program_id):
    eng = _make(AlterxEngine, fresh_db, program_id, "alterx")
    fake = [{"target": "dev.example.com", "source_engine": "alterx",
             "discovery_method": "subdomain_permutation", "result_id": "r1"}]
    with mock.patch.object(eng, "_run_alterx", return_value=fake):
        r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 1
    assert r.raw_results[0]["source_engine"] == "alterx"
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "alterx" for s in srcs)


def test_dnsgen(fresh_db, program_id):
    eng = _make(DnsgenEngine, fresh_db, program_id, "dnsgen")
    fake = [
        {"target": "dev.example.com", "source_engine": "dnsgen",
         "discovery_method": "domain_combination", "result_id": "r1"},
        {"target": "api.example.com", "source_engine": "dnsgen",
         "discovery_method": "domain_combination", "result_id": "r2"},
    ]
    with mock.patch.object(eng, "_run_dnsgen", return_value=fake):
        r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 2
    assert {x["target"] for x in r.raw_results} == {"dev.example.com", "api.example.com"}
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "dnsgen" for s in srcs)


def test_puredns(fresh_db, program_id):
    eng = _make(PurednsEngine, fresh_db, program_id, "puredns")
    fake = [{"target": "valid.example.com", "source_engine": "puredns",
             "discovery_method": "dns_validation", "result_id": "r1"}]
    with mock.patch.object(eng, "_run_puredns", return_value=fake):
        r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 1
    assert r.raw_results[0]["source_engine"] == "puredns"
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "puredns" for s in srcs)


def test_cloud_fingerprint(fresh_db, program_id):
    eng = _make(CloudFingerprintEngine, fresh_db, program_id, "cloud_fingerprint")
    fake = [{"target": "example.com", "source_engine": "cloud_fingerprint",
             "discovery_method": "cloud_fingerprint", "result_id": "r1"}]
    with mock.patch.object(eng, "_run_cloud_fp", return_value=fake):
        r = asyncio.run(eng.execute(_ctx(program_id, ["example.com"])))
    assert r.status == "completed"
    assert len(r.raw_results) == 1
    assert r.raw_results[0]["source_engine"] == "cloud_fingerprint"
    srcs = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "cloud_fingerprint" for s in srcs)
