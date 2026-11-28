"""Phase 6 test suite — resource control, DB hardening, auth extensions,
findings workflow extensions, alerting, config versioning, CLI, sanitization.

All offline / stdlib only (no external services).
"""

from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.risk.alerts import AlertEngine
from scanner.platform.auth import Auth
from scanner.core.config import ConfigVersionStore
from scanner.core.db import Database, SCHEMA_VERSION, User
from scanner.risk.findings import FindingWorkflow
from scanner.core.resources import AdaptiveConcurrency, ResourceMonitor
from scanner.platform.sanitize import (redact_secrets, safe_host, sanitize_filename,
                              sanitize_html, sanitize_text)
from scanner.platform.worker import Worker

STRONG = "Str0ng!Passw0rd"


def _db(d):
    return Database(Path(d) / "t.db")


def _seed_finding(db):
    did = db.upsert_domain("example.com")
    sid = db.record_scan(did, {"total": 1, "confirmed": 1, "manual": 0, "elapsed": 1.0},
                         "2026-01-01T00:00:00Z")
    return db.record_finding(sid, {"subdomain": "a.github.io",
                                   "matched_service": "GitHub Pages",
                                   "final_target": "a.github.io",
                                   "status": "vulnerable", "confidence": "high",
                                   "http_status": 404, "evidence": "x",
                                   "risk": {"severity": "high"}})


# ---- Module 1: resources ----
def test_resource_monitor_sample():
    mon = ResourceMonitor()
    s = mon.sample()
    assert set(s) >= {"cpu_percent", "cpu_cores", "memory_current_mb",
                      "memory_peak_mb"}
    assert mon.within_limits(max_cpu_percent=100.0) is True


def test_adaptive_concurrency():
    ac = AdaptiveConcurrency(initial=50, minimum=5, maximum=500, step=5)
    start = ac.value()
    for _ in range(20):
        ac.record(False)
    assert ac.value() < start
    low = ac.value()
    for _ in range(20):
        ac.record(True)
    assert ac.value() > low


# ---- Module 2: database hardening ----
def test_db_schema_version_and_integrity():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        assert db.schema_version() == SCHEMA_VERSION
        integ = db.integrity_check()
        assert integ["ok"] is True
        db.close()


# ---- Module 3/4: auth expiration + custom roles ----
def test_password_expiration_blocks_login():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        auth = Auth(db)
        auth.create_user("alice", "a@example.com", STRONG, role="admin")
        old = (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()
        with db.session() as s:
            u = s.get(User, 1)
            u.password_changed_at = old
            s.commit()
        assert auth.login("alice", STRONG) is None
        db.close()


def test_custom_roles_and_permission_editor():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        auth = Auth(db)
        auth.create_role("auditor", ["audit:read", "scans:read"])
        assert auth.has_permission("auditor", "audit:read") is True
        assert auth.has_permission("auditor", "scans:write") is False
        auth.set_role_permissions("auditor", ["scans:write"])
        assert auth.has_permission("auditor", "scans:write") is True
        db.close()


# ---- Module 5: findings extensions ----
def test_findings_team_inprogress_dedup_compare():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        fid = _seed_finding(db)
        wf = FindingWorkflow(db)
        wf.assign(fid, "bob", team="secops")
        assert wf.get(fid)["team"] == "secops"
        assert wf.transition(fid, "in_progress")["workflow_status"] == "in_progress"
        # duplicate detection
        fid2 = _seed_finding(db)
        dups = wf.find_duplicates()
        assert any(fid in group and fid2 in group for group in dups)
        diff = wf.compare(fid, fid2)
        assert "differences" in diff
        db.close()


# ---- Module 6: alerting ----
def test_alert_engine():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        eng = AlertEngine(db)
        alerts = eng.evaluate_event({"kind": "new", "host": "x.github.io"})
        assert alerts and alerts[0]["rule"] == "new_takeover_risk"
        res = eng.evaluate_results([{"status": "vulnerable", "severity": "high"}])
        assert res and res[0]["severity"] == "critical"
        aid = eng.list_alerts()[0]["id"]
        assert eng.acknowledge(aid) is True
        assert eng.list_alerts(acknowledged=True)
        db.close()


# ---- Module 7: config versioning ----
def test_config_versioning():
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config.yaml"
        cfg.write_text("settings: {}\n", encoding="utf-8")
        store = ConfigVersionStore(cfg)
        p = store.save_version("before")
        assert Path(p).exists()
        cfg.write_text("settings: {changed: true}\n", encoding="utf-8")
        versions = store.list_versions()
        assert versions
        store.restore(Path(versions[0]["name"]).name)
        assert "changed" not in cfg.read_text(encoding="utf-8")


# ---- Module 8: worker health ----
def test_worker_health():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)

        async def runner(root):
            return [{"status": "vulnerable", "severity": "low"}]

        w = Worker(db, runner, worker_id="w1")
        db.enqueue_job("example.com")
        w.run_once()
        h = w.health()
        assert h["worker_id"] == "w1"
        assert h["processed"] == 1
        assert h["healthy"] is True
        db.close()


# ---- Module 9: sanitization ----
def test_sanitize_helpers():
    assert "\x00" not in sanitize_text("a\x00b")
    assert sanitize_filename("../../etc/passwd") == "etc_passwd"
    assert "&lt;" in sanitize_html("<script>")
    assert "token***" in redact_secrets("token=abc123")
    assert safe_host("  Example.COM. ") == "example.com"


# ---- Module 10: CLI health ----
def test_cli_health():
    from click.testing import CliRunner
    from scanner.main import cli
    with tempfile.TemporaryDirectory() as d:
        res = CliRunner().invoke(cli, ["health", "--db", str(Path(d) / "h.db")])
        assert res.exit_code == 0
        assert "System Health" in res.output