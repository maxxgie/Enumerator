"""Phase 2 engine tests: cloud, tls, asn, ports.

Network-dependent calls (DNS, TLS handshake, port scan) are mocked so tests
are deterministic and offline.
"""

from __future__ import annotations

import asyncio
from unittest import mock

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


def _descriptor(engine_id: str, name: str, version: str = "1.0.0") -> EngineDescriptor:
    return EngineDescriptor(
        engine_id=engine_id,
        name=name,
        version=version,
        engine_type=EngineType.RECON,
        description=f"{name} test engine",
    )


def _context(pid: int, targets: list[str]) -> EngineExecutionContext:
    return EngineExecutionContext(
        execution_id="test-exec",
        program_id=pid,
        targets=targets,
        scope=None,
    )


def _make_engine(cls, db: Database, pid: int, engine_id: str):
    return cls(_descriptor(engine_id, engine_id.title()), db=db, program_id=pid)


# -- cloud -------------------------------------------------------------------


def test_cloud_detects_cloud_host_and_persists(fresh_db, program_id):
    eng = _make_engine(CloudEngine, fresh_db, program_id, "cloud")
    targets = ["example.com"]
    with mock.patch.object(
        eng, "_run_cloud_fingerprint", return_value=[]
    ), mock.patch.object(
        eng, "_resolve_dns", return_value=["1.2.3.4"]
    ), mock.patch(
        "scanner.engine_ecosystem.engines.cloud_engine.classify_ip",
        return_value={"cloud": "cloudflare", "cdn": "cloudflare", "asn": "", "org": ""},
    ):
        result = asyncio.run(eng.execute(_context(program_id, targets)))

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    item = result.raw_results[0]
    assert item["target"] == "example.com"
    assert item["ip"] == "1.2.3.4"
    assert item["cloud"] == "cloudflare"
    assert item["source_engine"] == "cloud"
    assert item["discovery_method"] == "cloud_cdn_detection"

    # DB persistence.
    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "cloud" for s in sources)
    cloud_source = next(s for s in sources if s.get("kind") == "cloud")
    rows = fresh_db.list_recon_results(cloud_source["id"])
    assert len(rows) == 1
    assert rows[0]["asset_value"] == "example.com"


def test_cloud_skips_non_cloud_ip(fresh_db, program_id):
    eng = _make_engine(CloudEngine, fresh_db, program_id, "cloud")
    with mock.patch.object(
        eng, "_resolve_dns", return_value=["10.0.0.5"]
    ), mock.patch(
        "scanner.engine_ecosystem.engines.cloud_engine.classify_ip",
        return_value={"cloud": "", "cdn": "", "asn": "", "org": ""},
    ):
        result = asyncio.run(eng.execute(_context(program_id, ["example.com"])))

    assert result.status == "completed"
    assert result.raw_results == []
    assert fresh_db.list_recon_sources(program_id) == []


# -- asn ---------------------------------------------------------------------


def test_asn_maps_host_and_persists(fresh_db, program_id):
    eng = _make_engine(AsnEngine, fresh_db, program_id, "asn")
    with mock.patch.object(
        eng, "_run_amass", return_value=[]
    ), mock.patch.object(
        eng, "_resolve_dns", return_value=["93.184.216.34"]
    ), mock.patch(
        "scanner.engine_ecosystem.engines.asn_engine.classify_ip",
        return_value={
            "asn": "AS15133", "org": "EdgeCast", "cloud": "", "cdn": "",
        },
    ):
        result = asyncio.run(eng.execute(_context(program_id, ["example.com"])))

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    item = result.raw_results[0]
    assert item["target"] == "example.com"
    assert item["ip"] == "93.184.216.34"
    assert item["asn"] == "AS15133"
    assert item["org"] == "EdgeCast"
    assert item["source_engine"] == "asn"
    assert item["discovery_method"] == "asn_mapping"

    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "asn" for s in sources)
    asn_source = next(s for s in sources if s.get("kind") == "asn")
    rows = fresh_db.list_recon_results(asn_source["id"])
    assert len(rows) == 1


# -- tls ---------------------------------------------------------------------


def test_tls_probes_host_and_persists(fresh_db, program_id):
    eng = _make_engine(TlsEngine, fresh_db, program_id, "tls")
    with mock.patch.object(eng, "_probe", return_value=True):
        result = asyncio.run(eng.execute(_context(program_id, ["example.com"])))

    assert result.status == "completed"
    assert len(result.raw_results) == 1
    item = result.raw_results[0]
    assert item["target"] == "example.com"
    assert item["port"] == 443
    assert item["protocol"] == "tls"
    assert item["source_engine"] == "tls"
    assert item["discovery_method"] == "tls_sni_probe"

    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "tls_sni" for s in sources)


def test_tls_no_tls_host(fresh_db, program_id):
    eng = _make_engine(TlsEngine, fresh_db, program_id, "tls")
    with mock.patch.object(eng, "_probe", return_value=False):
        result = asyncio.run(eng.execute(_context(program_id, ["example.com"])))

    assert result.status == "completed"
    assert result.raw_results == []
    assert fresh_db.list_recon_sources(program_id) == []


# -- ports -------------------------------------------------------------------


def test_ports_scans_and_persists(fresh_db, program_id):
    eng = _make_engine(PortsEngine, fresh_db, program_id, "ports")
    fake_scan_results = [
        {"port": 80, "state": "open", "service": "http", "protocol": "tcp", "banner": ""},
        {"port": 443, "state": "open", "service": "https", "protocol": "tcp", "banner": ""},
        {"port": 22, "state": "closed", "service": "ssh", "protocol": "tcp", "banner": ""},
    ]
    with mock.patch.object(eng, "_resolve_ip", return_value="1.2.3.4"), mock.patch.object(
        eng, "_run_naabu", return_value=fake_scan_results,
    ):
        result = asyncio.run(eng.execute(_context(program_id, ["example.com"])))

    assert result.status == "completed"
    open_items = [i for i in result.raw_results if i["state"] == "open"]
    assert len(open_items) == 2
    assert result.metrics.get("open_ports_found") == 2

    sources = fresh_db.list_recon_sources(program_id)
    assert any(s.get("kind") == "ports" for s in sources)
    ports_source = next(s for s in sources if s.get("kind") == "ports")
    rows = fresh_db.list_recon_results(ports_source["id"])
    assert len(rows) == 3


# -- lifecycle ----------------------------------------------------------------


@pytest.mark.parametrize(
    "cls,engine_id",
    [
        (CloudEngine, "cloud"),
        (TlsEngine, "tls"),
        (AsnEngine, "asn"),
        (PortsEngine, "ports"),
    ],
)
def test_engine_lifecycle(fresh_db, program_id, cls, engine_id):
    eng = _make_engine(cls, fresh_db, program_id, engine_id)
    assert asyncio.run(eng.install_check()) is True
    asyncio.run(eng.configure(eng.config))
    asyncio.run(eng.start())
    health = asyncio.run(eng.health_check())
    assert health.status.value == "healthy"
    asyncio.run(eng.stop())
    asyncio.run(eng.shutdown())
