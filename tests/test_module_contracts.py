"""Universal Module Contract framework tests (contracts/knowledge/lifecycle/planner)."""

import asyncio
import json
import tempfile

from scanner.core.db import Database
from scanner.gui import workspace
from scanner.platform.contracts.events import (
    DEFAULT_BUS,
    SERVICE_IDENTIFIED,
    TECHNOLOGY_DETECTED,
    PlatformEventBus,
)
from scanner.platform.contracts.knowledge import KnowledgeService, attach_intelligence
from scanner.platform.contracts.lifecycle import FindingLifecycle
from scanner.platform.contracts.model import (
    CONTRACT_VERSION,
    InputSpec,
    ModuleContract,
    OutputSpec,
)
from scanner.platform.contracts.planner import plan_modules, plan_stages
from scanner.platform.contracts.registry import ModuleRegistry, ensure_builtins


def _db():
    db = Database(tempfile.mkdtemp() + "/contracts.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    db.record_dns("www.example.com", "A", "www.example.com", "93.184.216.34")
    return db, pid


def _registry():
    reg = ModuleRegistry()
    ensure_builtins(registry=reg)
    return reg


# -- registry / builtins ---------------------------------------------------------

def test_builtins_cover_workspace_modules():
    reg = _registry()
    names = set(reg.names())
    for module in workspace.MODULES:
        assert module["id"] in names, module["id"]
    assert "workflow:recon" in names
    assert "workflow:security" in names
    assert reg.get("recon").version == CONTRACT_VERSION


def test_registry_duplicate_and_replace():
    reg = ModuleRegistry()
    contract = ModuleContract("demo", purpose="demo module")
    assert reg.register(contract) is contract
    try:
        reg.register(ModuleContract("demo", purpose="again"))
        raise AssertionError("expected duplicate registration error")
    except ValueError:
        pass
    reg.register(ModuleContract("demo", purpose="replaced"), replace=True)
    assert reg.get("demo").purpose == "replaced"
    assert reg.unregister("demo") is True
    assert reg.get("demo") is None


def test_plugin_module_registration():
    reg = ModuleRegistry()
    reg.register(ModuleContract(
        "acme-scanner", purpose="plugin scanner", category="security",
        outputs=(OutputSpec("finding"), OutputSpec("evidence")),
        publishes=(SERVICE_IDENTIFIED,)))
    assert "acme-scanner" in {c.name for c in reg.producers("finding")}
    assert "acme-scanner" in {c.name for c in reg.publishers(SERVICE_IDENTIFIED)}
    assert "acme-scanner" in reg.names()


def test_health_shape():
    db, pid = _db()
    reg = _registry()
    health = reg.health(db)
    assert health["recon"]["status"] in ("available", "ok", "degraded")
    assert health["recon"]["available"] is True
    assert "errors" in health["recon"]
    assert health["recon"]["reachable"] is True
    db.close()


def _contract(name, requires=(), produces=()):
    return ModuleContract(
        name, inputs=tuple(InputSpec(k) for k in requires),
        outputs=tuple(OutputSpec(k) for k in produces))


def test_health_unreachable_missing_producer():
    reg = ModuleRegistry()
    reg.register(_contract("orphan", requires=("asset",)))
    info = reg.health()["orphan"]
    assert info["reachable"] is False
    assert info["status"] == "unreachable"
    assert info["missing_kinds"] == ["asset"]
    assert any("no producer" in r and "asset" in r
               for r in info["unreachable_reasons"])


def test_health_unreachable_transitive():
    reg = ModuleRegistry()
    reg.register(_contract("dead-source", requires=("ghost_kind",),
                           produces=("asset",)))
    reg.register(_contract("dependent", requires=("asset",),
                           produces=("finding",)))
    health = reg.health()
    # Only producer chain dead -> dependent is unreachable too.
    assert health["dead-source"]["reachable"] is False
    assert health["dependent"]["reachable"] is False
    assert any("unreachable" in r and "dead-source" in r
               for r in health["dependent"]["unreachable_reasons"])


def test_health_alternative_producer_keeps_consumer_reachable():
    reg = ModuleRegistry()
    reg.register(_contract("dead-source", requires=("ghost_kind",),
                           produces=("asset",)))
    reg.register(_contract("live-source", produces=("asset",)))
    reg.register(_contract("saved", requires=("asset",)))
    health = reg.health()
    assert health["dead-source"]["reachable"] is False
    assert health["live-source"]["reachable"] is True
    assert health["saved"]["reachable"] is True
    assert health["saved"]["unreachable_reasons"] == []


def test_health_cycle_stays_reachable():
    reg = ModuleRegistry()
    reg.register(_contract("cycle-a", requires=("from_b",),
                           produces=("from_a",)))
    reg.register(_contract("cycle-b", requires=("from_a",),
                           produces=("from_b",)))
    health = reg.health()
    assert health["cycle-a"]["reachable"] is True
    assert health["cycle-b"]["reachable"] is True


def test_health_unreachable_keeps_execution_evidence():
    class _FakeDb:
        def list_jobs(self, limit=500):
            return [{"root": "orphan", "result": "", "status": "done",
                     "created_at": "2026-01-01T00:00:00",
                     "updated_at": "2026-01-01T00:01:00"}]

        def list_security_runs(self, limit=500):
            return []

    reg = ModuleRegistry()
    reg.register(_contract("orphan", requires=("asset",)))
    info = reg.health(_FakeDb())["orphan"]
    assert info["status"] == "unreachable"
    assert info["executions"] == 1
    assert info["last_run"] == "2026-01-01T00:01:00"


# -- event bus -------------------------------------------------------------------

def test_event_bus_delivery_and_isolation():
    bus = PlatformEventBus()
    seen = []

    def good(event):
        seen.append(event.kind)

    def bad(event):
        raise RuntimeError("boom")

    bus.subscribe(TECHNOLOGY_DETECTED, good)
    bus.subscribe(TECHNOLOGY_DETECTED, bad)
    bus.publish(TECHNOLOGY_DETECTED, 1, asset="www.example.com",
                source_module="technologies")
    assert seen == [TECHNOLOGY_DETECTED]
    assert len(bus.errors) == 1
    assert bus.recent(limit=10)[0]["kind"] == TECHNOLOGY_DETECTED
    assert bus.unsubscribe_module("__missing__") == 0


def test_network_bridge_maps_to_platform_kinds():
    bus = PlatformEventBus()
    event = bus.bridge_network_event(
        "service_identified", 7, asset="www.example.com",
        data={"service": "ssh", "port": 22})
    assert event is not None
    assert event.kind == SERVICE_IDENTIFIED
    assert bus.recent(limit=5)[0]["kind"] == SERVICE_IDENTIFIED


# -- knowledge service -------------------------------------------------------------

def test_knowledge_contribute_query_snapshot():
    db, pid = _db()
    bus = PlatformEventBus()
    svc = KnowledgeService(db, bus)
    out = svc.contribute(pid, "technology", "www.example.com", "web",
                         {"name": "nginx"}, 80)
    assert out["intel_id"]
    assert out["domain_id"]
    assert TECHNOLOGY_DETECTED in out["events"]
    rows = svc.query(pid, "technology", "www.example.com")
    assert any(str(r.get("name") or "") == "nginx" for r in rows)
    svc.contribute(pid, "endpoint", "www.example.com", "crawler",
                   {"path": "/login", "method": "GET"}, 70)
    snap = svc.snapshot(pid)
    assert snap["kinds"]["technology"]["count"] >= 1
    assert snap["kinds"]["endpoint"]["count"] >= 1
    assert snap["total"] >= 2
    db.close()


def test_attach_intelligence_records_intel():
    db, pid = _db()
    bus = PlatformEventBus()
    attach_intelligence(db, bus)
    bus.publish(TECHNOLOGY_DETECTED, pid, asset="www.example.com",
                source_module="technologies", data={"name": "apache"})
    rows = db.list_intel(pid, kind="technology")
    assert any(r["asset_value"] == "www.example.com" for r in rows)
    # dedup: second identical event does not add another row
    bus.publish(TECHNOLOGY_DETECTED, pid, asset="www.example.com",
                source_module="technologies", data={"name": "apache"})
    assert len(db.list_intel(pid, kind="technology")) == len(rows)
    db.close()


# -- finding lifecycle -------------------------------------------------------------

def test_finding_lifecycle_dedup_transition_promote():
    db, pid = _db()
    bus = PlatformEventBus()
    svc = FindingLifecycle(db, bus)
    first = svc.submit(pid, "mod-a", "xss", "https://www.example.com/a",
                       confidence="high")
    assert first["created"] is True
    second = svc.submit(pid, "mod-b", "xss", "https://www.example.com/a",
                        confidence="high")
    assert second["created"] is False
    assert second["candidate_id"] == first["candidate_id"]
    svc.transition(first["candidate_id"], "validated", program_id=pid,
                   source_module="validate")
    finding_id = svc.promote(pid, first["candidate_id"],
                             source_module="validate")
    assert finding_id
    findings = db.list_findings(limit=10, program_id=pid)
    assert any(f["id"] == finding_id for f in findings)
    db.close()


# -- planner -----------------------------------------------------------------------

def test_plan_stages_ordering_chain():
    reg = _registry()
    order = plan_stages(reg)
    pos = {name: i for i, name in enumerate(order)}
    assert pos["workflow:recon"] < pos["workflow:security"]
    assert pos["workflow:security"] < pos["workflow:validate"]
    assert pos["workflow:validate"] < pos["workflow:active_confirm"]
    assert pos["workflow:recon"] < pos["workflow:intelligence"]


def test_plan_modules_producer_closure():
    reg = _registry()
    plan = plan_modules(reg, kinds={"finding"})
    assert "recon" in plan
    assert any(name.startswith("security:") or name == "security"
               for name in plan)


# -- network bridge ------------------------------------------------------------------

def _connector(ip, port, timeout):
    if port == 22:
        return {"banner": "SSH-2.0-OpenSSH_8.9p1", "tls": {},
                "response_hash": "ssh", "error": ""}
    return {"banner": "", "tls": {}, "response_hash": "", "error": "closed"}


def test_network_collect_bridges_platform_events():
    from scanner.platform.network.scanner import NetworkScanner

    db, pid = _db()
    cfg = {"network_ports": [22], "network_max_hosts": 2,
           "network_max_ports": 10, "egress_guard": False,
           "rate_limit_global": 0.0, "rate_limit_per_host": 0.0}
    engine = NetworkScanner.for_program(db, pid, cfg, connector=_connector)
    asyncio.run(engine.collect("www.example.com"))
    kinds = {e["kind"] for e in DEFAULT_BUS.recent(limit=500)
             if e["program_id"] == pid}
    assert SERVICE_IDENTIFIED in kinds
    db.close()


# -- CLI -----------------------------------------------------------------------------

def test_cli_contracts_and_knowledge(tmp_path):
    from click.testing import CliRunner

    from scanner.main import cli

    dbpath = str(tmp_path / "cli.db")
    db = Database(dbpath)
    pid = db.create_program("p")
    db.close()

    runner = CliRunner()
    res = runner.invoke(cli, ["contracts", "list", "--db", dbpath, "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    names = {row["name"] for row in payload}
    assert "recon" in names and "workflow:recon" in names

    res = runner.invoke(cli, ["contracts", "show", "recon", "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "recon" in res.output

    res = runner.invoke(cli, ["contracts", "health", "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "recon" in res.output

    res = runner.invoke(cli, ["knowledge", "contribute", "--program", str(pid),
                              "--kind", "technology", "--asset", "www.example.com",
                              "--source", "web", "--db", dbpath,
                              "--data", '{"name": "nginx"}'])
    assert res.exit_code == 0, res.output

    res = runner.invoke(cli, ["knowledge", "query", "--program", str(pid),
                              "--kind", "technology", "--db", dbpath])
    assert res.exit_code == 0, res.output
    assert "nginx" in res.output

    res = runner.invoke(cli, ["knowledge", "snapshot", "--program", str(pid),
                              "--db", dbpath])
    assert res.exit_code == 0, res.output


# -- API -----------------------------------------------------------------------------

def _api(db):
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    auth = Auth(db)
    auth.create_user("admin1", "a@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "admin1")).scalar_one()
    return API(db, auth), key


def test_api_contracts_and_knowledge_routes():
    db, pid = _db()
    api, key = _api(db)
    code, payload = api.handle("GET", "/api/contracts", {"X-API-Key": key}, None)
    assert code == 200, payload
    assert any(c["name"] == "recon" for c in payload["contracts"])

    code, payload = api.handle("GET", "/api/contracts/health",
                               {"X-API-Key": key}, None)
    assert code == 200, payload
    assert "recon" in payload["health"]

    code, payload = api.handle("GET", "/api/contracts/recon",
                               {"X-API-Key": key}, None)
    assert code == 200 and payload["contract"]["name"] == "recon"

    code, _payload = api.handle("GET", "/api/contracts/nope",
                                {"X-API-Key": key}, None)
    assert code == 404

    code, payload = api.handle(
        "POST", "/api/knowledge", {"X-API-Key": key},
        {"program_id": pid, "kind": "technology", "asset": "www.example.com",
         "source_module": "web", "data": {"name": "nginx"}, "confidence": 80})
    assert code == 200, payload

    code, payload = api.handle(
        "GET", f"/api/knowledge?program_id={pid}&kind=technology",
        {"X-API-Key": key}, None)
    assert code == 200, payload
    assert payload["records"]
    db.close()


# -- GUI workspace ---------------------------------------------------------------------

def test_workspace_contracts_screen():
    db, pid = _db()
    svc = KnowledgeService(db, PlatformEventBus())
    svc.contribute(pid, "technology", "www.example.com", "web",
                   {"name": "nginx"}, 80)
    out = workspace.load(db, pid, {}, "contracts")
    subtabs = {s["id"]: len(s["result"].get("rows") or [])
               for s in out.get("subtabs", [])}
    assert subtabs.get("modules", 0) >= 90
    assert subtabs.get("knowledge", 0) >= 1
    assert "contracts" in {m["id"] for m in workspace.MODULES}
    db.close()


# -- unified report ----------------------------------------------------------------------

def test_unified_report_writes_file(tmp_path):
    from scanner.reporting.report import Report

    db, pid = _db()
    svc = KnowledgeService(db, PlatformEventBus())
    svc.contribute(pid, "technology", "www.example.com", "web",
                   {"name": "nginx"}, 80)
    result = Report(str(tmp_path)).save_unified_report(db, pid, tmp_path)
    assert result
    found = sorted(tmp_path.glob("unified*.json"))
    assert found, list(tmp_path.rglob("*"))
    payload = json.loads(found[0].read_text(encoding="utf-8"))
    assert payload
    db.close()
