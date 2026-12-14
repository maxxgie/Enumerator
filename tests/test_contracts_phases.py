"""Phase 5-14 integration tests: intelligence, reasoning, workflow
planning, finding lifecycle routing, knowledge history, unified
reporting, plugins, health, CLI/GUI access."""

import asyncio
import json
import tempfile
from pathlib import Path

import pytest

from scanner.core.db import Database
from scanner.platform.contracts.events import PlatformEventBus
from scanner.platform.contracts.intelligence import IntelligenceCorrelator
from scanner.platform.contracts.knowledge import KnowledgeService
from scanner.platform.contracts.reasoning import AssessmentReasoner
from scanner.platform.contracts.registry import ModuleRegistry, ensure_builtins

pytestmark = pytest.mark.slow


def _db():
    db = Database(tempfile.mkdtemp() + "/phases.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.record_dns("www.example.com", "A", "www.example.com", "93.184.216.34")
    return db, pid


def _seed_knowledge(db, pid):
    svc = KnowledgeService(db, PlatformEventBus())
    svc.contribute(pid, "technology", "www.example.com", "web",
                   {"name": "nginx"}, 80)
    svc.contribute(pid, "endpoint", "www.example.com", "crawler",
                   {"path": "/login"}, 70)
    svc.contribute(pid, "service", "www.example.com", "network",
                   {"service": "telnet", "port": 23,
                    "ip": "93.184.216.34", "risk_level": "high"}, 85)
    return svc


# -- Phase 5: intelligence layer -------------------------------------------------

def test_correlate_snapshot_relationship_and_hypothesis():
    db, pid = _db()
    _seed_knowledge(db, pid)
    corr = IntelligenceCorrelator(db, PlatformEventBus())
    out = corr.correlate_snapshot(pid)
    assert out["assets"] >= 1
    assert out["relationships"] >= 1
    assert out["hypotheses"] >= 1
    rels = db.list_relations(pid)
    assert any(r.get("relation") == "runs"
               and r.get("dst_value") == "nginx" for r in rels)
    hyps = db.list_hypotheses(pid)
    assert any(h.get("category") == "misconfiguration" for h in hyps)
    recs = corr.recommendations(pid)
    assert recs and recs[0]["priority"] >= 60
    db.close()


def test_intelligence_live_event_path():
    from scanner.platform.contracts import attach_intelligence
    from scanner.platform.contracts.events import TECHNOLOGY_DETECTED

    db, pid = _db()
    bus = PlatformEventBus()
    attach_intelligence(db, bus)
    bus.publish(TECHNOLOGY_DETECTED, pid, asset="www.example.com",
                source_module="web", data={"name": "apache"})
    rows = db.list_intel(pid, kind="technology")
    assert any(r["asset_value"] == "www.example.com" for r in rows)
    db.close()


# -- Phase 6: reasoning coordinator ------------------------------------------------

def test_reasoner_assess_gaps_ready_and_decision():
    db, pid = _db()
    _seed_knowledge(db, pid)
    out = AssessmentReasoner(db).assess(pid, record=True)
    assert "technology" in out["known"]
    assert "endpoint" in out["known"]
    gap_modules = {g["module"] for g in out["unknown_gaps"]}
    # No asset targets recorded: recon's required asset input is a gap.
    assert "recon" in gap_modules
    assert out["validation_queue"] == []
    assert any(h["category"] == "misconfiguration"
               for h in out["open_hypotheses"])
    assert out["decision_id"]
    decisions = db.list_reasoning_decisions(pid, kind="assessment")
    assert decisions
    db.close()


def test_reasoner_validation_queue():
    db, pid = _db()
    db.record_vuln_candidate(pid, "xss", location="https://www.example.com/a",
                             rule="module:test", confidence="high")
    out = AssessmentReasoner(db).assess(pid, record=False, correlate=False)
    assert len(out["validation_queue"]) == 1
    assert out["validation_queue"][0]["vuln_class"] == "xss"
    db.close()


# -- Phase 7: workflow integration ---------------------------------------------------

def test_contract_plan_stage():
    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import contract_plan

    db, pid = _db()
    _seed_knowledge(db, pid)
    ctx = WorkflowContext(db=db, program_id=pid, root="prog", cfg_dict={},
                          scope=None, audit=None, metrics=None, fpdb=None)
    res = asyncio.run(contract_plan(ctx))
    assert "workflow:contract_plan" in res["order"]
    assert "workflow:recon" in res["order"]
    assert "recon" in {g.split(":")[-1] for g in res["gaps"]} or res["gaps"]
    reg = ensure_builtins(db, ModuleRegistry())
    assert reg.get("workflow:contract_plan") is not None
    db.close()


def test_intelligence_stage_correlates():
    from scanner.workflow.engine import WorkflowContext
    from scanner.workflow.workflows import intelligence

    db, pid = _db()
    _seed_knowledge(db, pid)
    ctx = WorkflowContext(db=db, program_id=pid, root="prog", cfg_dict={},
                          scope=None, audit=None, metrics=None, fpdb=None)
    res = asyncio.run(intelligence(ctx))
    assert res["correlated_assets"] >= 1
    db.close()


# -- Phase 8: lifecycle routing in network bridge -------------------------------------

def _connector(ip, port, timeout):
    if port == 23:
        return {"banner": "Telnet service", "tls": {},
                "response_hash": "telnet", "error": ""}
    return {"banner": "", "tls": {}, "response_hash": "", "error": "closed"}


def test_network_bridge_uses_lifecycle_dedup():
    from scanner.platform.network.scanner import NetworkScanner

    db, pid = _db()
    cfg = {"network_ports": [23], "network_max_hosts": 2,
           "network_max_ports": 10, "egress_guard": False,
           "rate_limit_global": 0.0, "rate_limit_per_host": 0.0}
    engine = NetworkScanner.for_program(db, pid, cfg, connector=_connector)
    asyncio.run(engine.collect("www.example.com"))
    asyncio.run(engine.collect("www.example.com"))
    cands = db.list_vuln_candidates(
        pid, vuln_class="network_exposure:telnet", limit=50)
    assert len(cands) == 1
    assert cands[0].get("rule") == "module:network"
    db.close()


# -- Phase 9: knowledge history / change detection -------------------------------------

def test_knowledge_history_and_changes():
    db, pid = _db()
    svc = _seed_knowledge(db, pid)
    rows = svc.history(pid, asset="www.example.com")
    assert len(rows) >= 3
    stamps = [str(r.get("fetched_at") or "") for r in rows]
    assert stamps == sorted(stamps)
    changes = svc.changes_since(pid, "1970-01-01T00:00:00+00:00")
    assert len(changes) >= 3
    future = svc.changes_since(pid, "2999-01-01T00:00:00+00:00")
    assert future == []
    db.close()


# -- Phase 10: unified reporting -----------------------------------------------------------

def test_unified_report_sections(tmp_path):
    from scanner.reporting.report import Report

    db, pid = _db()
    _seed_knowledge(db, pid)
    IntelligenceCorrelator(db, PlatformEventBus()).correlate_snapshot(pid)
    Report(str(tmp_path)).save_unified_report(db, pid, tmp_path)
    files = sorted(tmp_path.glob("unified*.json"))
    assert files
    rows = json.loads(files[0].read_text(encoding="utf-8"))
    sections = {r.get("section") for r in rows}
    assert {"knowledge", "service", "technology", "hypothesis"} <= sections
    db.close()


# -- Phase 12: plugins ------------------------------------------------------------------------

def test_plugin_loader_directory(tmp_path):
    from scanner.platform.contracts.plugins import load_plugins

    (tmp_path / "acme_plugin.py").write_text(
        "from scanner.platform.contracts.model import ModuleContract, OutputSpec\n"
        "CONTRACT = ModuleContract('acme-scan', purpose='plugin', "
        "category='security', outputs=(OutputSpec('finding'),))\n",
        encoding="utf-8")
    (tmp_path / "broken_plugin.py").write_text(
        "raise RuntimeError('boom')\n", encoding="utf-8")
    (tmp_path / "_private.py").write_text(
        "raise RuntimeError('must be skipped')\n", encoding="utf-8")
    reg = ModuleRegistry()
    report = load_plugins(reg, tmp_path)
    assert "acme-scan" in report["loaded"]
    assert reg.get("acme-scan") is not None
    assert report["errors"], "broken plugin must be reported, not raised"
    assert "acme-scan" in {c.name for c in reg.producers("finding")}
    dbpath = Path(tmp_path) / "x.db"
    assert not dbpath.exists()


def test_plugin_register_hook(tmp_path):
    from scanner.platform.contracts.plugins import load_plugin_file

    (tmp_path / "hook_plugin.py").write_text(
        "from scanner.platform.contracts.model import ModuleContract\n"
        "def register_contracts(registry):\n"
        "    registry.register(ModuleContract('hooked', purpose='hook'))\n",
        encoding="utf-8")
    reg = ModuleRegistry()
    row = load_plugin_file(reg, tmp_path / "hook_plugin.py")
    assert row["loaded"] == ["hooked"]
    assert reg.get("hooked") is not None


# -- Phase 13: health metrics --------------------------------------------------------------------

def test_health_error_rate_and_executions():
    db, pid = _db()
    reg = ensure_builtins(db, ModuleRegistry())
    job_id = db.enqueue_job("recon")
    db.finish_job(job_id, "failed", {"error": "boom"})
    health = reg.health(db)
    info = health["recon"]
    assert info["executions"] >= 1
    assert info["errors"] >= 1
    assert info["error_rate"] > 0
    assert info["status"] == "degraded"
    assert "last_duration_seconds" in info
    db.close()


# -- Phase 11/14: CLI access ------------------------------------------------------------------------

def test_cli_assess_plugins_history(tmp_path):
    from click.testing import CliRunner

    from scanner.main import cli

    dbpath = str(tmp_path / "cli.db")
    db = Database(dbpath)
    pid = db.create_program("p")
    db.close()

    runner = CliRunner()
    res = runner.invoke(cli, ["contracts", "assess", "--program", str(pid),
                              "--db", dbpath, "--no-record", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["program_id"] == pid
    assert "unknown_gaps" in payload

    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    (plugins_dir / "p1.py").write_text(
        "from scanner.platform.contracts.model import ModuleContract\n"
        "CONTRACT = ModuleContract('cli-plugin', purpose='cli plugin')\n",
        encoding="utf-8")
    res = runner.invoke(cli, ["contracts", "plugins", str(plugins_dir),
                              "--db", dbpath, "--json"])
    assert res.exit_code == 0, res.output
    assert "cli-plugin" in json.loads(res.output)["loaded"]

    res = runner.invoke(cli, ["knowledge", "history", "--program", str(pid),
                              "--db", dbpath])
    assert res.exit_code == 0, res.output


# -- Phase 11: GUI access ----------------------------------------------------------------------------

def test_workspace_contracts_health_columns():
    from scanner.gui import workspace

    db, pid = _db()
    out = workspace.load(db, pid, {}, "contracts")
    subtab = next(s for s in out["subtabs"] if s["id"] == "modules")
    columns = {c[0] for c in subtab["result"]["columns"]}
    assert {"executions", "errors", "status"} <= columns
    rows = subtab["result"]["rows"]
    assert any(r["name"] == "workflow:recon" for r in rows)
    db.close()
