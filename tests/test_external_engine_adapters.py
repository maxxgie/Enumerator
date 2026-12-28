"""Tests for the external CLI engine adapters and their scheduler wiring."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from scanner.engine_ecosystem.builtin import BuiltinEngines
from scanner.engine_ecosystem.catalog import (
    ENGINE_CATALOG,
    MANDATORY_ENGINE_IDS,
)
from scanner.engine_ecosystem.contracts import (
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineType,
)
from scanner.engine_ecosystem.engines.amass_engine import AmassEngine
from scanner.engine_ecosystem.engines.assetfinder_engine import (
    AssetfinderEngine,
)
from scanner.engine_ecosystem.engines.ffuf_engine import FfufEngine
from scanner.engine_ecosystem.engines.gau_engine import GauEngine
from scanner.engine_ecosystem.engines.masscan_engine import MasscanEngine
from scanner.engine_ecosystem.engines.massdns_engine import MassdnsEngine
from scanner.engine_ecosystem.engines.nmap_engine import NmapEngine
from scanner.engine_ecosystem.engines.nuclei_engine import NucleiEngine
from scanner.engine_ecosystem.engines.rustscan_engine import RustscanEngine
from scanner.engine_ecosystem.engines.sslyze_engine import SslyzeEngine
from scanner.engine_ecosystem.engines.waybackurls_engine import (
    WaybackurlsEngine,
)
from scanner.engine_ecosystem.recon_pipeline import ReconPipeline
from scanner.gui.workspace import load as load_workspace


def _descriptor(engine_id: str, engine_type=EngineType.RECON):
    return EngineDescriptor(
        engine_id=engine_id,
        name=engine_id.title(),
        version="1.0.0",
        engine_type=engine_type,
    )


def _make(engine_cls, db, pid, tmp_path, extra=None, engine_type=EngineType.RECON):
    values = {
        "audit_log": str(tmp_path / "audit.jsonl"),
        "record_to_db": True,
    }
    values.update(extra or {})
    engine = engine_cls(
        _descriptor(engine_cls.key, engine_type),
        EngineConfig(engine_id=engine_cls.key, values=values),
        db=db,
        program_id=pid,
    )
    engine._binary_path = "fake-bin"
    return engine


def _context(targets, db, pid):
    return EngineExecutionContext(
        execution_id="test-exec",
        program_id=pid,
        targets=list(targets),
        scope=db.list_scope_rules(pid),
        mode="active",
    )


def _stdout_runner(stdout: str, rc: int = 0, stderr: str = ""):
    async def runner(args, *, stdin_data=None, timeout=None):
        return rc, stdout, stderr

    return runner


def _ffuf_runner():
    async def runner(args, *, stdin_data=None, timeout=None):
        out_path = args[args.index("-o") + 1]
        u = args[args.index("-u") + 1]
        base = u.replace("/FUZZ", "")
        payload = {
            "results": [
                {
                    "url": f"{base}/admin?x=1",
                    "status": 403,
                    "length": 123,
                    "content_type": "text/html",
                    "input": {"FUZZ": "admin"},
                },
                {
                    "url": f"{base}/.git/HEAD",
                    "status": 200,
                    "length": 10,
                    "content_type": "text/plain",
                    "input": {"FUZZ": ".git/HEAD"},
                },
            ]
        }
        Path(out_path).write_text(json.dumps(payload), encoding="utf-8")
        return 0, "", ""

    return runner


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.com"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

NUCLEI_JSON = json.dumps({
    "template-id": "CVE-2024-0001",
    "template-path": "cves/2024/CVE-2024-0001.yaml",
    "info": {
        "name": "Example Nginx Exposure",
        "severity": "high",
        "description": "An exposed nginx status endpoint was detected.",
        "tags": ["nginx", "exposure"],
        "reference": ["https://example.com/advisory"],
        "remediation": "Restrict access to the status endpoint.",
        "classification": {
            "cve-id": ["CVE-2024-0001"],
            "cwe-id": ["CWE-200"],
            "cvss-score": 7.5,
        },
    },
    "host": "https://sub.example.com",
    "matched-at": "https://sub.example.com/nginx_status?x=1",
    "matcher-name": "status",
    "extracted-results": ["1"],
    "ip": "93.184.216.34",
    "timestamp": "2026-12-24T00:00:00Z",
})


def test_every_mandatory_engine_has_an_adapter_and_builtin_entry():
    ids = set(BuiltinEngines.ids())
    for engine_id in MANDATORY_ENGINE_IDS:
        entry = next(e for e in ENGINE_CATALOG if e.engine_id == engine_id)
        assert entry.adapter is True
        assert engine_id in ids, f"{engine_id} missing from BuiltinEngines"
    # Honest metadata: adapter=False entries need not be in BuiltinEngines.


def test_amass_and_assetfinder_normalize_and_persist(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    amass = _make(AmassEngine, fresh_db, program_id, tmp)
    amass._run_command = _stdout_runner(
        'sub.example.com (FQDN)\n{"name": "api.example.com"}\n'
        "evil.other.com\n"
    )
    res = asyncio.run(
        amass.execute(_context(["example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert {r["target"] for r in res.raw_results} == {
        "sub.example.com", "api.example.com",
    }

    assetfinder = _make(AssetfinderEngine, fresh_db, program_id, tmp)
    assetfinder._run_command = _stdout_runner(
        "dev.example.com\nmail.example.com\nnot a host\n"
    )
    res2 = asyncio.run(
        assetfinder.execute(_context(["example.com"], fresh_db, program_id))
    )
    assert res2.status == "completed", res2.errors
    assert {r["target"] for r in res2.raw_results} == {
        "dev.example.com", "mail.example.com",
    }

    sources = {s["kind"]: s for s in fresh_db.list_recon_sources(program_id)}
    assert sources["amass"]["result_count"] == 2
    assert sources["assetfinder"]["result_count"] == 2
    amass_rows = fresh_db.list_recon_results(
        program_id, sources["amass"]["id"]
    )
    assert {r["asset_value"] for r in amass_rows} == {
        "sub.example.com", "api.example.com",
    }
    targets = {t["value"] for t in fresh_db.list_targets(program_id)}
    assert {"sub.example.com", "dev.example.com"} <= targets


def test_massdns_normalizes_dns_records(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    engine = _make(MassdnsEngine, fresh_db, program_id, tmp)
    lines = "\n".join([
        json.dumps({"name": "a.example.com.", "type": "A",
                    "status": "NOERROR", "data": "1.2.3.4"}),
        json.dumps({"name": "a.example.com.", "type": "AAAA",
                    "status": "NOERROR", "data": "2001:db8::1"}),
        json.dumps({"name": "b.example.com.", "type": "CNAME",
                    "status": "NOERROR", "data": "a.example.com."}),
        json.dumps({"name": "dead.example.com.", "type": "A",
                    "status": "NXDOMAIN", "data": ""}),
    ])
    engine._run_command = _stdout_runner(lines)
    res = asyncio.run(
        engine.execute(_context(["example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    by_host = {r["target"]: r for r in res.raw_results}
    assert set(by_host) == {"a.example.com", "b.example.com"}
    assert by_host["a.example.com"]["a_records"] == ["1.2.3.4"]
    assert by_host["a.example.com"]["ip"] == "1.2.3.4"
    assert by_host["b.example.com"]["cname_records"] == ["a.example.com"]

    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "massdns"
    )
    rows = fresh_db.list_recon_results(program_id, source["id"])
    raw = {r["asset_value"]: r["raw"] for r in rows}
    assert raw["a.example.com"]["a_records"] == ["1.2.3.4"]
    assert fresh_db.cached_dns("a.example.com", "A") == ["1.2.3.4"]


def test_gau_and_waybackurls_persist_web_urls_and_parameters(
    fresh_db, program_id
):
    tmp = Path(fresh_db.path).parent
    gau = _make(GauEngine, fresh_db, program_id, tmp)
    gau._run_command = _stdout_runner(
        json.dumps({"url": "https://sub.example.com/old?p=1",
                    "status": 200, "mime": "text/html",
                    "source": "wayback"})
        + "\nhttps://sub.example.com/plain?q=2\n"
    )
    res = asyncio.run(
        gau.execute(_context(["example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert {r["url"] for r in res.raw_results} == {
        "https://sub.example.com/old?p=1",
        "https://sub.example.com/plain?q=2",
    }

    wayback = _make(WaybackurlsEngine, fresh_db, program_id, tmp)
    wayback._run_command = _stdout_runner(
        "https://sub.example.com/legacy?q=9\nnot-a-url\n"
    )
    res2 = asyncio.run(
        wayback.execute(_context(["example.com"], fresh_db, program_id))
    )
    assert res2.status == "completed", res2.errors
    assert len(res2.raw_results) == 1

    urls = fresh_db.list_web_urls(program_id, limit=100)
    assert {(u["source"], u["url"]) for u in urls} >= {
        ("gau", "https://sub.example.com/old?p=1"),
        ("gau", "https://sub.example.com/plain?q=2"),
        ("waybackurls", "https://sub.example.com/legacy?q=9"),
    }
    params = fresh_db.list_web_parameters(program_id, limit=100)
    assert {(p["name"], p["source"]) for p in params} >= {
        ("p", "gau"), ("q", "gau"), ("q", "waybackurls"),
    }


def test_ffuf_persists_urls_endpoints_and_parameters(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    wordlist = tmp / "words.txt"
    wordlist.write_text("admin\n.git/HEAD\n", encoding="utf-8")
    engine = _make(
        FfufEngine, fresh_db, program_id, tmp,
        extra={"ffuf_wordlist": str(wordlist), "ffuf_timeout_seconds": 10},
    )
    engine._run_command = _ffuf_runner()
    res = asyncio.run(
        engine.execute(
            _context(["https://sub.example.com"], fresh_db, program_id)
        )
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 2
    cmd = engine._build_command(
        "https://sub.example.com", str(wordlist), "out.json"
    )
    assert "-of" in cmd and "-w" in cmd and "FUZZ" in cmd[cmd.index("-u") + 1]

    urls = fresh_db.list_web_urls(program_id, limit=100)
    assert {u["url"] for u in urls if u["source"] == "ffuf"} == {
        "https://sub.example.com/admin?x=1",
        "https://sub.example.com/.git/HEAD",
    }
    endpoints = fresh_db.list_endpoints(program_id, limit=100)
    assert {e["path"] for e in endpoints if e["source"] == "ffuf"} == {
        "/admin", "/.git/HEAD",
    }
    params = fresh_db.list_web_parameters(program_id, limit=100)
    assert any(p["name"] == "x" and p["source"] == "ffuf" for p in params)
    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "ffuf"
    )
    assert source["result_count"] == 2


def test_nmap_persists_ports_services_and_banners(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    engine = _make(NmapEngine, fresh_db, program_id, tmp)
    engine._run_command = _stdout_runner(NMAP_XML)
    res = asyncio.run(
        engine.execute(_context(["app.example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 1
    item = res.raw_results[0]
    assert item["target"] == "app.example.com"
    assert item["ip"] == "93.184.216.34"
    assert item["open_ports"] == [80, 22]
    assert item["services"] == ["http", "ssh"]
    cmd = engine._build_command(["app.example.com"])
    assert "-sV" in cmd and "--top-ports" in cmd and "-oX" in cmd

    scans = fresh_db.list_port_scans(program_id)
    assert {(s["port"], s["service"]) for s in scans} >= {
        (80, "http"), (22, "ssh"),
    }
    services = fresh_db.list_network_services(program_id)
    assert {s["service"] for s in services} >= {"http", "ssh"}
    fingerprints = fresh_db.list_service_fingerprints(program_id)
    assert any("nginx" in (f["version"] or "").lower() for f in fingerprints)
    banners = fresh_db.list_banner_evidence(program_id)
    assert any("OpenSSH" in (b["raw"] or "") for b in banners)
    ips = fresh_db.list_ip_assets(program_id)
    assert any(i["ip"] == "93.184.216.34" and 80 in i["ports"] for i in ips)
    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "nmap"
    )
    assert source["result_count"] == 1


MASSCAN_JSON = """[
{   "ip": "93.184.216.34",   "timestamp": "1700000000", "ports": [
{   "port": 80,   "proto": "tcp",   "recv": "syn-ack", "status": "open" },
{   "port": 22,   "proto": "tcp",   "recv": "syn-ack", "status": "open" },
{   "port": 443,  "proto": "tcp",   "status": "closed" } ] }
]
"""

RUSTSCAN_TEXT = """Open 93.184.216.34:22
Open 93.184.216.34:80
Nmap scan report for app.example.com (93.184.216.34)
Host is up (0.0010s latency).
PORT     STATE SERVICE VERSION
22/tcp   open  ssh     OpenSSH 9.0
80/tcp   open  http    nginx 1.18.0
443/tcp  closed https
"""


def _sslyze_output() -> str:
    return json.dumps({
        "server_scan_results": [{
            "server_location": {
                "hostname": "app.example.com",
                "ip_address": "93.184.216.34",
                "port": 443,
            },
            "scan_result": {
                "certificate_info": {
                    "status": "COMPLETED",
                    "result": {"certificate_deployments": [{
                        "leaf_certificate_subject_matches_hostname": True,
                        "received_certificate_chain": [{
                            "subject": {"rfc4514_string": "CN=app.example.com"},
                            "issuer": {"rfc4514_string": "CN=Example CA"},
                            "serial_number": "1234",
                            "not_valid_before": "2026-01-01T00:00:00Z",
                            "not_valid_after": "2026-12-31T00:00:00Z",
                            "sha256_fingerprint": "ab" * 32,
                            "subject_alternative_name": [
                                "app.example.com", "www.example.com",
                            ],
                        }],
                        "path_validation_results": [
                            {"was_validation_successful": True},
                        ],
                    }]},
                },
                "tls_1_2_cipher_suites": {
                    "status": "COMPLETED",
                    "result": {
                        "is_tls_version_supported": True,
                        "accepted_cipher_suites": [{"cipher_suite": {"name": "A"}}],
                    },
                },
                "tls_1_3_cipher_suites": {
                    "status": "COMPLETED",
                    "result": {
                        "is_tls_version_supported": True,
                        "accepted_cipher_suites": [{"cipher_suite": {"name": "B"}}],
                    },
                },
                "tls_1_0_cipher_suites": {
                    "status": "COMPLETED",
                    "result": {
                        "is_tls_version_supported": False,
                        "accepted_cipher_suites": [],
                    },
                },
                "heartbleed": {
                    "status": "COMPLETED",
                    "result": {"is_vulnerable_to_heartbleed": True},
                },
            },
        }],
    })


def test_masscan_parses_json_and_persists_ports(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    engine = _make(MasscanEngine, fresh_db, program_id, tmp)
    engine._run_command = _stdout_runner(MASSCAN_JSON)
    res = asyncio.run(
        engine.execute(_context(["app.example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 1
    item = res.raw_results[0]
    assert item["target"] == "app.example.com"
    assert item["ip"] == "93.184.216.34"
    assert item["open_ports"] == [22, 80]
    assert set(item["services"]) == {"ssh", "http"}
    cmd = engine._build_command(["app.example.com"])
    assert "-oJ" in cmd and "-p" in cmd

    scans = fresh_db.list_port_scans(program_id)
    assert {(s["port"], s["service"]) for s in scans} >= {
        (22, "ssh"), (80, "http"),
    }
    services = fresh_db.list_network_services(program_id)
    assert {s["service"] for s in services} >= {"ssh", "http"}
    ips = fresh_db.list_ip_assets(program_id)
    assert any(i["ip"] == "93.184.216.34" and 80 in i["ports"] for i in ips)
    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "masscan"
    )
    assert source["result_count"] == 1


def test_rustscan_parses_output_and_persists_services(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    engine = _make(RustscanEngine, fresh_db, program_id, tmp)
    engine._run_command = _stdout_runner(RUSTSCAN_TEXT)
    res = asyncio.run(
        engine.execute(_context(["app.example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 1
    item = res.raw_results[0]
    assert item["target"] == "app.example.com"
    assert item["open_ports"] == [22, 80]
    assert set(item["services"]) == {"ssh", "http"}

    scans = fresh_db.list_port_scans(program_id)
    assert {(s["port"], s["service"]) for s in scans} >= {
        (22, "ssh"), (80, "http"),
    }
    fingerprints = fresh_db.list_service_fingerprints(program_id)
    assert any("nginx" in (f["version"] or "").lower() for f in fingerprints)
    banners = fresh_db.list_banner_evidence(program_id)
    assert any("OpenSSH" in (b["raw"] or "") for b in banners)
    services = fresh_db.list_network_services(program_id)
    assert {s["service"] for s in services} >= {"ssh", "http"}
    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "rustscan"
    )
    assert source["result_count"] == 1


def test_sslyze_parses_json_and_persists_tls_findings(
    fresh_db, program_id
):
    tmp = Path(fresh_db.path).parent
    engine = _make(SslyzeEngine, fresh_db, program_id, tmp)
    engine._run_command = _stdout_runner(_sslyze_output())
    res = asyncio.run(
        engine.execute(_context(["app.example.com"], fresh_db, program_id))
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 1
    item = res.raw_results[0]
    assert item["target"] == "app.example.com"
    assert item["ip"] == "93.184.216.34"
    assert item["port"] == 443
    assert item["tls_versions"] == ["TLS 1.2", "TLS 1.3"]
    assert item["accepted_cipher_count"] == 2
    assert item["certificate"]["issuer"] == "CN=Example CA"
    assert item["certificate"]["sha256"] == "ab" * 32
    assert "Heartbleed" in item["vulnerabilities"]
    cmd = engine._build_command(["app.example.com"])
    assert any(arg.startswith("--json_out") for arg in cmd)

    scans = fresh_db.list_port_scans(program_id)
    assert any(
        s["port"] == 443 and s["service"] == "https" and s["tls_enabled"]
        for s in scans
    )
    services = fresh_db.list_network_services(program_id)
    assert any(s["service"] == "https" for s in services)
    certs = fresh_db.list_certs("app.example.com")
    assert any(c["issuer"] == "CN=Example CA" for c in certs)
    exposures = fresh_db.list_network_exposures(program_id)
    assert any(
        e["exposure_type"] == "tls_vulnerability" for e in exposures
    )
    source = next(
        s for s in fresh_db.list_recon_sources(program_id)
        if s["kind"] == "sslyze"
    )
    assert source["result_count"] == 1


def test_nuclei_persists_findings_evidence_and_intel(fresh_db, program_id):
    tmp = Path(fresh_db.path).parent
    engine = _make(
        NucleiEngine, fresh_db, program_id, tmp,
        engine_type=EngineType.VULN_TEMPLATE,
    )
    engine._run_command = _stdout_runner(NUCLEI_JSON + "\n")
    res = asyncio.run(
        engine.execute(
            _context(["https://sub.example.com"], fresh_db, program_id)
        )
    )
    assert res.status == "completed", res.errors
    assert len(res.raw_results) == 1
    item = res.raw_results[0]
    assert item["title"] == "Example Nginx Exposure"
    assert item["severity"] == "high"
    assert item["template_id"] == "CVE-2024-0001"
    assert item["target"] == "sub.example.com"
    assert item["cwe"] == "CWE-200" and item["cve"] == "CVE-2024-0001"

    findings = fresh_db.list_findings(program_id=program_id, limit=100)
    assert any(
        f["title"] == "Example Nginx Exposure"
        and f["severity"] == "high"
        and f["service"] == "nuclei"
        for f in findings
    )
    sec_findings = fresh_db.list_security_findings(
        program_id=program_id, limit=100
    )
    assert any(f["title"] == "Example Nginx Exposure" for f in sec_findings)
    evidence = fresh_db.list_security_evidence(
        program_id=program_id, limit=100
    )
    assert any(e["check_name"] == "nuclei" for e in evidence)
    intel = fresh_db.list_intel(
        program_id, kind="vulnerability", limit=100
    )
    assert any(i["source"] == "nuclei" for i in intel)


def _fake_subfinder():
    class FakeSubfinder:
        engine_id = "subfinder"

        async def execute(self, context):
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="subfinder",
                status="completed",
                raw_results=[{"target": "sub.example.com"}],
            )

    return FakeSubfinder()


def _fake_httpx():
    class FakeHttpx:
        engine_id = "httpx"

        async def execute(self, context):
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id="httpx",
                status="completed",
                raw_results=[{
                    "target": "sub.example.com",
                    "url": "https://sub.example.com",
                    "endpoint": "https://sub.example.com",
                }],
            )

    return FakeHttpx()


def test_new_engines_run_through_scheduler_and_gui_loads(
    fresh_db, program_id, tmp_path
):
    from scanner.gui.workspace import MODULE_BY_ID

    for module_id in (
        "recon", "dns", "network", "historical", "parameters",
        "crawler", "security",
    ):
        assert module_id in MODULE_BY_ID

    wordlist = tmp_path / "words.txt"
    wordlist.write_text("admin\n.git/HEAD\n", encoding="utf-8")
    audit = str(tmp_path / "audit.jsonl")

    amass = _make(AmassEngine, fresh_db, program_id, tmp_path,
                  extra={"audit_log": audit})
    amass._run_command = _stdout_runner("sub.example.com\n")
    assetfinder = _make(AssetfinderEngine, fresh_db, program_id, tmp_path,
                        extra={"audit_log": audit})
    assetfinder._run_command = _stdout_runner("dev.example.com\n")
    massdns = _make(MassdnsEngine, fresh_db, program_id, tmp_path,
                    extra={"audit_log": audit})
    massdns._run_command = _stdout_runner(
        json.dumps({"name": "a.example.com.", "type": "A",
                    "status": "NOERROR", "data": "1.2.3.4"}) + "\n"
    )
    gau = _make(GauEngine, fresh_db, program_id, tmp_path,
                extra={"audit_log": audit})
    gau._run_command = _stdout_runner(
        "https://sub.example.com/old?p=1\n"
    )
    wayback = _make(WaybackurlsEngine, fresh_db, program_id, tmp_path,
                    extra={"audit_log": audit})
    wayback._run_command = _stdout_runner(
        "https://sub.example.com/legacy?q=2\n"
    )
    ffuf = _make(FfufEngine, fresh_db, program_id, tmp_path,
                 extra={"audit_log": audit, "ffuf_wordlist": str(wordlist)})
    ffuf._run_command = _ffuf_runner()
    nmap = _make(NmapEngine, fresh_db, program_id, tmp_path,
                 extra={"audit_log": audit})
    nmap._run_command = _stdout_runner(NMAP_XML)
    nuclei = _make(NucleiEngine, fresh_db, program_id, tmp_path,
                   extra={"audit_log": audit},
                   engine_type=EngineType.VULN_TEMPLATE)
    nuclei._run_command = _stdout_runner(NUCLEI_JSON + "\n")

    adapters = [amass, assetfinder, massdns, gau, wayback, ffuf, nmap, nuclei]
    for engine in adapters:
        engine._discover_binary = lambda: "fake-bin"  # type: ignore[method-assign]

    events = []
    pipe = ReconPipeline(
        fresh_db,
        program_id,
        cfg={"authorization": {"ports": True}},
        engines=[_fake_subfinder(), _fake_httpx(), *adapters],
        on_event=lambda e: events.append(e),
    )
    result = asyncio.run(pipe.run(["example.com"], mode="full"))
    by_id = {s.engine_id: s for s in result.engines}
    for engine_id in (
        "subfinder", "httpx", "amass", "assetfinder", "massdns",
        "gau", "waybackurls", "ffuf", "nmap", "nuclei",
    ):
        assert engine_id in by_id, f"{engine_id} not scheduled: {result}"
        assert by_id[engine_id].status == "completed", (
            engine_id, by_id[engine_id].errors
        )
    assert pipe._scheduler is not None
    assert any(getattr(e, "type", "") == "task.completed" for e in events)
    completed_engines = {getattr(e, "engine", "") for e in events
                         if getattr(e, "type", "") == "task.completed"}
    assert {"amass", "nuclei", "ffuf", "nmap"} <= completed_engines

    kinds = {s["kind"] for s in fresh_db.list_recon_sources(program_id)}
    assert {
        "amass", "assetfinder", "massdns", "gau", "waybackurls",
        "ffuf", "nmap",
    } <= kinds
    assert any(
        f["title"] == "Example Nginx Exposure"
        for f in fresh_db.list_findings(program_id=program_id, limit=100)
    )

    # GUI workspace loaders expose the stored normalized results.
    recon = load_workspace(fresh_db, program_id, {}, "recon")
    subtabs = {st["id"]: st["result"]["rows"] for st in recon["subtabs"]}
    active_sources = {r.get("source_kind") for r in subtabs["active"]}
    assert {"amass", "assetfinder", "massdns", "nmap"} <= active_sources
    subs = {r.get("asset_value") for r in subtabs["subdomains"]}
    assert {"sub.example.com", "dev.example.com", "a.example.com",
            "app.example.com"} <= subs

    dns = load_workspace(fresh_db, program_id, {}, "dns")
    dns_tabs = {st["id"]: st["result"]["rows"] for st in dns["subtabs"]}
    assert any(
        r.get("name") == "a.example.com" and r.get("value") == "1.2.3.4"
        and r.get("source") == "massdns"
        for r in dns_tabs["dnsx"]
    )

    network = load_workspace(fresh_db, program_id, {}, "network")
    net_tabs = {st["id"]: st["result"]["rows"] for st in network["subtabs"]}
    assert any(
        r.get("asset_value") == "app.example.com" and r.get("port") == 80
        for r in net_tabs["ports"]
    )
    assert any(
        r.get("asset_value") == "app.example.com" and r.get("service") == "http"
        for r in net_tabs["services"]
    )

    historical = load_workspace(fresh_db, program_id, {}, "historical")
    hist_rows = historical["subtabs"][0]["result"]["rows"]
    hist_urls = {r.get("url") for r in hist_rows}
    assert "https://sub.example.com/old?p=1" in hist_urls
    assert "https://sub.example.com/legacy?q=2" in hist_urls
    assert "https://sub.example.com/admin?x=1" in hist_urls

    parameters = load_workspace(fresh_db, program_id, {}, "parameters")
    param_names = {
        r.get("name") for r in parameters["subtabs"][0]["result"]["rows"]
    }
    assert {"p", "q", "x"} <= param_names

    crawler = load_workspace(fresh_db, program_id, {}, "crawler")
    crawler_tabs = {
        st["id"]: st["result"]["rows"] for st in crawler["subtabs"]
    }
    assert any(
        r.get("path") == "/admin" for r in crawler_tabs["endpoints"]
    )

    security = load_workspace(fresh_db, program_id, {}, "security")
    sec_tabs = {st["id"]: st["result"]["rows"] for st in security["subtabs"]}
    assert any(
        r.get("title") == "Example Nginx Exposure"
        for r in sec_tabs["findings"]
    )
    assert any(
        r.get("check_name") == "nuclei" for r in sec_tabs["evidence"]
    )
