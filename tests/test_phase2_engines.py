import asyncio
import socket
from unittest.mock import MagicMock, patch

import pytest

from scanner.core.db import Database
from scanner.engine_ecosystem.contracts import (
    EngineDescriptor,
    EngineExecutionContext,
    EngineType,
)
from scanner.engine_ecosystem.engines.asn_engine import AsnEngine
from scanner.engine_ecosystem.engines.cloud_engine import CloudEngine
from scanner.engine_ecosystem.engines.ports_engine import PortsEngine
from scanner.engine_ecosystem.engines.tls_engine import TlsEngine
from scanner.engine_ecosystem.recon_pipeline import ReconPipeline, run_recon_sync


def _asn_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="asn", name="ASN", version="1.0.0", engine_type=EngineType.RECON
    )


def _tls_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="tls", name="TLS", version="1.0.0", engine_type=EngineType.RECON
    )


def _cloud_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="cloud", name="Cloud", version="1.0.0", engine_type=EngineType.RECON
    )


def _ports_descriptor() -> EngineDescriptor:
    return EngineDescriptor(
        engine_id="ports", name="Ports", version="1.0.0", engine_type=EngineType.RECON
    )


def _make_context(db, pid, targets=None, mode="passive", scope_rules=None):
    return EngineExecutionContext(
        execution_id="test-exec",
        program_id=pid,
        targets=targets or [],
        scope=scope_rules,
        mode=mode,
    )


# --- ASN Engine ---


def test_asn_engine_resolves_and_classifies(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = AsnEngine(_asn_descriptor(), db=fresh_db, program_id=program_id)

    with patch.object(socket, "getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
    ]), patch(
        "scanner.engine_ecosystem.engines.asn_engine.classify_ip",
        return_value={"ip": "93.184.216.34", "cloud": "", "cdn": "", "asn": "AS15133",
                      "org": "example-org", "country": ""},
    ):
        result = asyncio.run(
            engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
        )

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    entry = result.raw_results[0]
    assert entry["target"] == "example.com"
    assert entry["ip"] == "93.184.216.34"
    assert entry["asn"] == "AS15133"

    # Verify DB persistence.
    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "asn" for s in sources)


def test_asn_engine_out_of_scope(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = AsnEngine(_asn_descriptor(), db=fresh_db, program_id=program_id)

    scope_rules = [{"kind": "allow", "target_type": "domain", "target": "example.com"}]
    result = asyncio.run(
        engine.execute(_make_context(fresh_db, program_id, targets=["evil.com"], scope_rules=scope_rules))
    )
    assert result.status == "completed"
    assert len(result.raw_results) == 0


# --- TLS Engine ---


def test_tls_engine_probe_success(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = TlsEngine(_tls_descriptor(), db=fresh_db, program_id=program_id)

    with patch.object(engine, "_probe", return_value=True):
        result = asyncio.run(
            engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
        )

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    assert result.raw_results[0]["port"] == 443
    assert result.raw_results[0]["protocol"] == "tls"


def test_tls_engine_probe_failure(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = TlsEngine(_tls_descriptor(), db=fresh_db, program_id=program_id)

    with patch.object(socket, "create_connection", side_effect=OSError("refused")):
        result = asyncio.run(
            engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
        )

    assert result.status == "completed"  # probe failures don't fail the engine
    assert len(result.raw_results) == 0
    assert len(result.errors) == 0  # probe exceptions are swallowed, not errors


# --- Cloud Engine ---


def test_cloud_engine_detects_cloud_host(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = CloudEngine(_cloud_descriptor(), db=fresh_db, program_id=program_id)

    with patch.object(socket, "getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0)),
    ]), patch(
        "scanner.engine_ecosystem.engines.cloud_engine.classify_ip",
        return_value={"ip": "1.2.3.4", "cloud": "aws", "cdn": "", "asn": "",
                      "org": "", "country": ""},
    ):
        result = asyncio.run(
            engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
        )

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    assert result.raw_results[0]["cloud"] == "aws"
    assert result.raw_results[0]["target"] == "example.com"


def test_cloud_engine_skips_non_cloud(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = CloudEngine(_cloud_descriptor(), db=fresh_db, program_id=program_id)

    with patch.object(socket, "getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.2.3.4", 0)),
    ]), patch(
        "scanner.engine_ecosystem.engines.cloud_engine.classify_ip",
        return_value={"ip": "1.2.3.4", "cloud": "", "cdn": "", "asn": "",
                      "org": "", "country": ""},
    ):
        result = asyncio.run(
            engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
        )

    assert result.status == "completed"
    assert len(result.raw_results) == 0


# --- Ports Engine ---


def test_ports_engine_scan(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    engine = PortsEngine(_ports_descriptor(), db=fresh_db, program_id=program_id)

    fake_results = [
        {
            "port": 80, "protocol": "tcp", "state": "open", "service": "http",
            "banner": "Apache", "response_hash": "", "error": "", "tls": {},
        },
        {
            "port": 443, "protocol": "tcp", "state": "open", "service": "https",
            "banner": "", "response_hash": "", "error": "", "tls": {},
        },
        {
            "port": 22, "protocol": "tcp", "state": "closed", "service": "ssh",
            "banner": "", "response_hash": "", "error": "refused", "tls": {},
        },
    ]

    with patch.object(socket, "getaddrinfo", return_value=[
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
    ]), patch.object(
        PortsEngine, "_ports_to_scan", return_value=[80, 443, 22]
    ), patch(
        "scanner.engine_ecosystem.engines.ports_engine.PortScanner.scan",
        return_value=fake_results,
    ):
            result = asyncio.run(
                engine.execute(_make_context(fresh_db, program_id, targets=["example.com"]))
            )

    assert result.status == "completed"
    assert result.metrics.get("open_ports_found") == 2
    open_ports = [e for e in result.raw_results if e.get("state") == "open"]
    assert len(open_ports) == 2


def test_ports_engine_no_targets(program_id):
    engine = PortsEngine(_ports_descriptor(), program_id=program_id)
    result = asyncio.run(
        engine.execute(_make_context(None, program_id, targets=[], mode="passive"))
    )
    assert result.status == "failed"
    assert "no targets provided" in result.errors[0]


# --- Recon Pipeline ---


def test_pipeline_passive_mode_subfinder_only(fresh_db, program_id):
    from unittest.mock import MagicMock

    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[{"target": "a.example.com"}, {"target": "b.example.com"}],
            )

    class FakePermutation:
        engine_id = "permutation"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="permutation",
                status="completed",
                raw_results=[],
            )

    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[FakeSubfinder(), FakePermutation()],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert [s.engine_id for s in result.engines] == ["subfinder"]
    assert result.total == 2
    assert result.ok


def test_pipeline_active_mode_includes_permutation(fresh_db, program_id):
    from unittest.mock import MagicMock

    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[{"target": "dev.example.com"}],
            )

    class FakePermutation:
        engine_id = "permutation"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="permutation",
                status="completed",
                raw_results=[{"target": "api.example.com"}],
            )

    pipe = ReconPipeline(
        fresh_db,
        program_id,
        engines=[FakeSubfinder(), FakePermutation()],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="active"))
    assert {s.engine_id for s in result.engines} == {"subfinder", "permutation"}
    assert result.total == 2
    assert result.ok


def test_pipeline_full_mode_with_ports_requires_auth(fresh_db, program_id):
    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[],
            )

    class FakePorts:
        engine_id = "ports"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="ports",
                status="completed",
                raw_results=[],
            )

    # Without authorization, ports should be skipped in full mode.
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={},
        engines=[FakeSubfinder(), FakePorts()],
    )
    result = asyncio.run(pipe.run(["example.com"], mode="full"))
    assert "ports" not in [s.engine_id for s in result.engines]
    assert result.ok

    # With authorization, ports should run.
    pipe2 = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"authorization": {"ports": True}},
        engines=[FakeSubfinder(), FakePorts()],
    )
    result2 = asyncio.run(pipe2.run(["example.com"], mode="full"))
    assert "ports" in [s.engine_id for s in result2.engines]
    assert result2.ok


def test_pipeline_out_of_scope(fresh_db, program_id):
    fresh_db.add_scope_rule(program_id, "allow", "domain", "example.com")
    class FakeSubfinder:
        engine_id = "subfinder"
        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[],
            )
    pipe = ReconPipeline(fresh_db, program_id, engines=[FakeSubfinder()])
    result = asyncio.run(pipe.run(["evil.com"], mode="passive"))
    assert result.engines == []
    assert any("out-of-scope" in e for e in result.errors)
    assert not result.ok


def test_pipeline_merged_and_diff(fresh_db, program_id):
    from unittest.mock import MagicMock

    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            from scanner.engine_ecosystem.contracts import EngineExecutionResult
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[{"target": "new.example.com"}],
            )

    pipe = ReconPipeline(fresh_db, program_id, engines=[FakeSubfinder()])
    result = asyncio.run(pipe.run(["example.com"], mode="passive"))
    assert "merged" in result.__dataclass_fields__
    assert "diff" in result.__dataclass_fields__
    assert result.ok
