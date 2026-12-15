"""Canonical graph (schema v41) tests.

Covers node merge/provenance semantics, legacy-store projection and
deduplication across stores, sync idempotency, the AEK completion hook,
and the `graph` CLI group.
"""

from __future__ import annotations

import hashlib
import json

from click.testing import CliRunner

from scanner.core.canonical_graph_store import CanonicalGraphStore
from scanner.core.db import SCHEMA_VERSION
from scanner.core.db_models import (
    Domain,
    Evidence,
    EvidenceLink,
    EvidenceRecord,
    Finding,
    IntelAsset,
    Scan,
    SecurityCheckRun,
    SecurityEvidence,
    SecurityFinding,
    Subdomain,
    Target,
    WebUrl,
)
from scanner.main import cli
from scanner.platform.execution import ExecutionService, HandlerRegistry

FAST = {"backoff_base": 0.01, "backoff_cap": 0.05, "poll_interval": 0.01}


def _insert(db, model, **kw) -> int:
    with db.session() as s:
        row = model(**kw)
        s.add(row)
        s.commit()
        s.refresh(row)
        return int(row.id)


def _seed_legacy(db, pid: int) -> dict:
    dom = _insert(db, Domain, root="example.com")
    _insert(db, Subdomain, domain_id=dom, host="app.example.com",
            status="confirmed", severity="high", service="https")
    scan = _insert(db, Scan, domain_id=dom, program_id=pid,
                   started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:01:00")
    _insert(db, Target, program_id=pid, value="APP.Example.com", type="subdomain")
    intel = _insert(db, IntelAsset, program_id=pid, asset_type="subdomain",
                    value="app.example.com", normalized_value="app.example.com",
                    confidence=70, source_module="recon")
    _insert(db, WebUrl, program_id=pid,
            url="https://APP.example.com:443/login?x=1#frag",
            method="GET", status=200)
    finding = _insert(db, Finding, scan_id=scan, program_id=pid,
                      title="Reflected XSS", vuln_class="xss",
                      subdomain="app.example.com", target="app.example.com",
                      status="confirmed", severity="high", confidence="high",
                      workflow_status="new")
    ev = _insert(db, Evidence, program_id=pid, kind="http",
                 path="reports/x.txt", sha256="abc123")
    _insert(db, EvidenceLink, finding_id=finding, evidence_id=ev)
    run = _insert(db, SecurityCheckRun, check_name="xss", program_id=pid,
                  root="example.com", asset="app.example.com")
    secev = _insert(db, SecurityEvidence, run_id=run, program_id=pid,
                    check_name="xss", asset="app.example.com",
                    url="https://app.example.com/login", raw_data="payload",
                    severity="high", confidence=80)
    _insert(db, SecurityFinding, run_id=run, title="Reflected XSS",
            severity="critical", confidence=90, asset="app.example.com",
            evidence_id=secev, workflow_status="new")
    _insert(db, EvidenceRecord, program_id=pid, asset_id=intel,
            finding_id=finding, evidence_type="http_response", title="resp",
            content_hash="def456", source_module="crawl")
    return {"domain": dom, "scan": scan, "finding": finding}


def _service(db, registry=None, cfg=None) -> ExecutionService:
    return ExecutionService(db, registry=registry or HandlerRegistry(),
                            cfg_dict=cfg or {},
                            scheduler_kwargs=dict(FAST))


# -- schema / upsert semantics ---------------------------------------------------

def test_schema_v41_graph_tables(fresh_db, program_id):
    assert SCHEMA_VERSION == "41"
    stats = CanonicalGraphStore(fresh_db).stats(program_id)
    assert stats["nodes"] == 0 and stats["edges"] == 0 and stats["sources"] == 0


def test_upsert_merges_and_tracks_provenance(fresh_db, program_id):
    store = CanonicalGraphStore(fresh_db)
    first = store.upsert_node(
        program_id, "host", "APP.example.com", confidence=30, severity="low",
        attributes={"a": 1, "keep": "yes"},
        source={"table": "targets", "id": 1})
    second = store.upsert_node(
        program_id, "host", "app.example.com", confidence=80, severity="high",
        attributes={"b": 2, "a": ""},
        source={"table": "subdomains", "id": 9})
    assert second["id"] == first["id"]
    assert second["confidence"] == 80
    assert second["severity"] == "high"
    assert second["attributes"]["a"] == 1  # empty never overwrites
    assert second["attributes"]["b"] == 2
    assert {s["source_table"] for s in second["sources"]} == {"targets", "subdomains"}
    # repeating a source is a no-op (idempotent provenance)
    again = store.upsert_node(program_id, "host", "app.example.com",
                              source={"table": "targets", "id": 1})
    assert len(again["sources"]) == 2
    assert store.find_node(program_id, "host", "App.Example.COM")["id"] == first["id"]


def test_upsert_url_normalization(fresh_db, program_id):
    store = CanonicalGraphStore(fresh_db)
    node = store.upsert_node(program_id, "url",
                             "HTTPS://APP.Example.com:443/login#frag")
    assert node["key"] == "https://app.example.com/login"
    found = store.find_node(program_id, "url", "https://app.example.com/login")
    assert found["id"] == node["id"]


def test_edge_dedup_and_self_loop(fresh_db, program_id):
    store = CanonicalGraphStore(fresh_db)
    a = store.upsert_node(program_id, "host", "a.example.com")
    b = store.upsert_node(program_id, "host", "b.example.com")
    edge, created = store.add_edge(program_id, a["id"], b["id"], "contains",
                                   confidence=40)
    assert created
    edge2, created2 = store.add_edge(program_id, a["id"], b["id"], "contains",
                                     confidence=90)
    assert not created2 and edge2["id"] == edge["id"] and edge2["confidence"] == 90
    assert store.add_edge(program_id, a["id"], a["id"], "contains") == (None, False)


# -- legacy sync -------------------------------------------------------------------

def test_sync_legacy_merges_across_stores(fresh_db, program_id):
    _seed_legacy(fresh_db, program_id)
    store = CanonicalGraphStore(fresh_db)
    result = store.sync_program(program_id)
    for table in ("domains", "subdomains", "targets", "intel_assets", "web_urls",
                  "findings", "security_findings", "evidence", "evidence_links",
                  "evidence_records", "security_evidence"):
        assert result["sources"].get(table, 0) >= 1, table

    host = store.find_node(program_id, "host", "app.example.com")
    assert host is not None
    tables = {s["source_table"] for s in host["sources"]}
    assert {"subdomains", "targets", "intel_assets"} <= tables

    root = store.find_node(program_id, "host", "example.com")
    root_edges = store.edges_for(root["id"], direction="out")
    assert any(e["relation"] == "contains" and e["dst_node_id"] == host["id"]
               for e in root_edges)

    url = store.find_node(program_id, "url", "https://app.example.com/login?x=1")
    assert url is not None
    assert any(e["relation"] == "serves" and e["dst_node_id"] == url["id"]
               for e in store.edges_for(host["id"], direction="out"))

    # legacy Finding + SecurityFinding with same host/title merge into one node
    finding = store.find_node(program_id, "finding", "app.example.com|reflected xss")
    assert finding is not None
    assert {"findings", "security_findings"} <= {
        s["source_table"] for s in finding["sources"]}
    assert finding["severity"] == "critical"  # max wins
    assert finding["confidence"] == 90
    out = store.edges_for(finding["id"], direction="out")
    assert any(e["relation"] == "observed_on" and e["dst_node_id"] == host["id"]
               for e in out)
    evidenced_by = {e["dst_node_id"] for e in out if e["relation"] == "evidenced_by"}
    ev_legacy = store.find_node(program_id, "evidence", "abc123")
    ev_record = store.find_node(program_id, "evidence", "def456")
    ev_security = store.find_node(
        program_id, "evidence", hashlib.sha256(b"payload").hexdigest())
    assert {ev_legacy["id"], ev_record["id"], ev_security["id"]} <= evidenced_by

    neigh = store.neighbors(root["id"], depth=2)
    assert finding["key"] in {n["key"] for n in neigh["nodes"]}


def test_sync_is_idempotent(fresh_db, program_id):
    _seed_legacy(fresh_db, program_id)
    store = CanonicalGraphStore(fresh_db)
    first = store.sync_program(program_id)
    second = store.sync_program(program_id)
    assert (first["nodes"], first["edges"], first["graph_sources"]) == (
        second["nodes"], second["edges"], second["graph_sources"])


def test_sync_program_isolation(fresh_db, program_id):
    other = fresh_db.create_program("other")
    _seed_legacy(fresh_db, other)
    store = CanonicalGraphStore(fresh_db)
    store.sync_program(program_id)
    assert store.stats(program_id)["nodes"] == 0
    assert store.stats(other)["nodes"] == 0  # untouched until its own sync
    store.sync_program(other)
    assert store.stats(other)["nodes"] > 0
    assert store.stats(program_id)["nodes"] == 0


# -- AEK completion hook -------------------------------------------------------------

async def _writer(ctx):
    with ctx.db.session() as s:
        s.add(Target(program_id=ctx.program_id, value="hook.example.com",
                     type="subdomain"))
        s.commit()
    return {"ok": True}


async def test_aek_completion_syncs_graph(fresh_db, program_id):
    registry = HandlerRegistry()
    registry.register("test:writer", _writer)
    svc = _service(fresh_db, registry)
    out = await svc.run_nodes(program_id, "example.com",
                              [{"node_key": "w", "kind": "test:writer"}])
    assert out["execution"]["status"] == "completed"
    node = CanonicalGraphStore(fresh_db).find_node(
        program_id, "host", "hook.example.com")
    assert node is not None
    assert any(s["source_table"] == "targets" for s in node["sources"])


async def test_aek_completion_sync_can_be_disabled(fresh_db, program_id):
    registry = HandlerRegistry()
    registry.register("test:writer", _writer)
    svc = _service(fresh_db, registry, cfg={"canonical_graph_sync": False})
    out = await svc.run_nodes(program_id, "example.com",
                              [{"node_key": "w", "kind": "test:writer"}])
    assert out["execution"]["status"] == "completed"
    assert CanonicalGraphStore(fresh_db).find_node(
        program_id, "host", "hook.example.com") is None


# -- CLI --------------------------------------------------------------------------------

def test_graph_cli(fresh_db, program_id):
    _seed_legacy(fresh_db, program_id)
    runner = CliRunner()
    db_path = str(fresh_db.path)

    synced = runner.invoke(cli, ["graph", "sync", "--db", db_path,
                                 "--program", str(program_id)])
    assert synced.exit_code == 0, synced.output

    listed = runner.invoke(cli, ["graph", "list", "--db", db_path,
                                 "--program", str(program_id),
                                 "--kind", "host", "--json"])
    assert listed.exit_code == 0, listed.output
    rows = json.loads(listed.output)
    assert any(r["key"] == "app.example.com" for r in rows)

    stats = runner.invoke(cli, ["graph", "stats", "--db", db_path,
                                "--program", str(program_id)])
    assert stats.exit_code == 0 and "nodes=" in stats.output

    found = runner.invoke(cli, ["graph", "find", "--db", db_path,
                                "--program", str(program_id), "--kind", "host",
                                "--key", "APP.example.com"])
    assert found.exit_code == 0, found.output

    missing = runner.invoke(cli, ["graph", "show", "--db", db_path,
                                  "--node-id", "999999"])
    assert missing.exit_code != 0
