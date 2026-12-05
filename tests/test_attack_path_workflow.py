import asyncio
import os
import tempfile

from scanner.core.db import Database
from scanner.platform.intel.attack_path import AttackPathEngine
from scanner.platform.vuln.workflow import WorkflowEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/ap.db")
    pid = db.create_program("p")
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    return db, pid


def test_attack_path_builds_nodes_and_ranks():
    db, pid = _db()
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    f1 = db.add_security_finding(pid, "High XSS",
                                 asset="https://example.com/a",
                                 severity="high")
    c1 = db.record_vuln_candidate(pid, "xss", location="https://example.com/a",
                                  rule="r", confidence="high")
    db.link_finding(c1, f1)
    engine = AttackPathEngine.for_program(db, pid)
    out = engine.build(limit=50)
    assert out["count"] >= 2
    assert any(n["kind"] == "finding" for n in out["nodes"])
    assert any(p["score"] > 0 for p in out["paths"])
    db.close()


def test_workflow_report_stage_offline():
    db, pid = _db()
    engine = WorkflowEngine.for_program(
        db, pid, {"workflow": {"report_dir": tempfile.mkdtemp()}})
    out = asyncio.run(engine.run(stages=("report",)))
    assert out["status"] in ("complete", "partial")
    assert out["stages"]["report"]["status"] == "ok"
    assert out["stages"]["report"]["findings"] == 0
    db.close()


def test_workflow_unknown_stage_skipped():
    db, pid = _db()
    engine = WorkflowEngine.for_program(db, pid)
    out = asyncio.run(engine.run(stages=("bogus",)))
    assert out["stages"]["bogus"]["status"] == "skipped"
    db.close()