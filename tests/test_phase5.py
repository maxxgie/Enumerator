"""Phase 5 test suite — enterprise upgrades.

Covers: scanning engine stats/priority, database health/retention/restore/jobs,
auth password policy + TOTP + sessions + reset, asset management, finding workflow,
structured logging, config profiles, fingerprint validation/versioning, report
executive/comparison, monitoring scheduler, and the self-hosted dashboard.
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.risk.assets import AssetInventory
from scanner.core.audit import AuditLog, StructuredLogger
from scanner.platform.auth import (Auth, generate_totp_secret, totp_now, totp_uri,
                          validate_password_policy, verify_totp)
from scanner.core.config import (apply_profile, export_config, load_config,
                            validate_config, backup_config)
from scanner.core.db import Database
from scanner.risk.findings import FindingWorkflow, WorkflowError
from scanner.verify.fingerprints import Fingerprint, FingerprintDB
from scanner.risk.monitor import ScanScheduler
from scanner.platform.queue import ScanQueue, ScanStats, RetryableError, retry_delay
from scanner.reporting.report import Report
from scanner.reporting import web

STRONG = "Str0ng!Passw0rd"


def _db(d):
    return Database(Path(d) / "t.db")


def _seed(db):
    did = db.upsert_domain("example.com")
    sid = db.record_scan(did, {"total": 1, "confirmed": 1, "manual": 0, "elapsed": 1.0},
                         "2026-01-01T00:00:00Z")
    fid = db.record_finding(sid, {"subdomain": "a.github.io",
                                  "matched_service": "GitHub Pages",
                                  "final_target": "a.github.io", "status": "vulnerable",
                                  "confidence": "high", "http_status": 404,
                                  "evidence": "x", "risk": {"severity": "high"}})
    return did, sid, fid


# ---- Module 1: scanning engine ----
def test_queue_stats_and_priority():
    q = ScanQueue()
    q.add("low.example.com", priority=1)
    q.add("high.example.com", priority=9)
    order = q._ordered()
    assert order[0] == "high.example.com"

    seen = []
    q.on_progress = lambda s: seen.append(s.progress_pct)

    async def w(h):
        return {"subdomain": h}

    import asyncio
    res = asyncio.run(q.run(w, 2))
    assert len(res) == 2
    assert q.stats.completed == 2 and q.stats.progress_pct == 100.0
    assert seen  # progress callback fired


def test_queue_retryable_and_backoff():
    q = ScanQueue(hosts=["a", "b"])

    async def w(h):
        raise RetryableError()

    import asyncio
    asyncio.run(q.run(w, 2))
    assert set(q.retry_failed()) == {"a", "b"}
    assert retry_delay(0) == 0.5 and retry_delay(10) == 120.0


# ---- Module 2: database ----
def test_db_health_restore_jobs():
    d = tempfile.mkdtemp()
    db = _db(d)
    _seed(db)
    assert db.health_check()["healthy"] is True
    jid = db.enqueue_job("example.com")
    assert db.get_job(jid)["status"] == "queued"
    assert db.list_jobs(status="queued")[0]["id"] == jid
    assert db.get_scan(1)["total"] == 1
    backup = db.backup(str(Path(d) / "bk.db"))
    db.purge_old_scans(0)
    assert db.stats()["scans"] == 0
    db.restore(backup)
    assert db.stats()["scans"] == 1
    db.close()


# ---- Module 4: auth & security ----
def test_password_policy_and_totp():
    assert validate_password_policy("short")  # violations
    assert validate_password_policy(STRONG) == []
    secret = generate_totp_secret()
    code = totp_now(secret)
    assert verify_totp(secret, code)
    assert not verify_totp(secret, "000000") or code == "000000"
    assert totp_uri(secret, "alice").startswith("otpauth://")


def test_auth_2fa_lockout_reset():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        auth = Auth(db)
        auth.create_user("alice", "a@x.com", STRONG, role="admin")
        # 2FA enrolment + login
        enroll = auth.enroll_totp("alice")
        code = totp_now(enroll["secret"])
        token = auth.login("alice", STRONG, totp_code=code)
        assert token and auth.session_valid(token)
        assert auth.list_sessions("alice")
        auth.revoke_session(token)
        assert not auth.session_valid(token)
        # lockout after 5 failures
        for _ in range(5):
            auth.login("alice", "wrong")
        assert auth.login("alice", STRONG, totp_code=totp_now(enroll["secret"])) is None
        # reset workflow
        raw = auth.request_reset("alice")
        auth.reset_password("alice", raw, "An0ther!Passw0rd")
        assert auth.login("alice", "An0ther!Passw0rd", totp_code=totp_now(enroll["secret"]))
        db.close()


# ---- Module 5: assets ----
def test_asset_management():
    with tempfile.TemporaryDirectory() as d:
        inv = AssetInventory(d)
        inv.record("example.com", [{"subdomain": "a.github.io", "status": "vulnerable",
                                    "matched_service": "GitHub Pages",
                                    "risk": {"severity": "high"}}])
        inv.set_criticality("example.com", "a.github.io", "critical")
        inv.classify("example.com", "a.github.io", "production")
        inv.add_to_group("example.com", "a.github.io", "edge")
        inv.add_note("example.com", "a.github.io", "owned by team A")
        inv.relate("example.com", "a.github.io", "b.github.io")
        ranked = inv.risk_rank("example.com")
        assert ranked[0]["host"] == "a.github.io"
        assert ranked[0]["score"] == 20  # high(4) * critical(5)
        assert "edge" in inv.groups("example.com")


# ---- Module 6: finding workflow ----
def test_finding_workflow():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        _, _, fid = _seed(db)
        wf = FindingWorkflow(db)
        assert wf.get(fid)["workflow_status"] == "new"
        wf.transition(fid, "reviewing", actor="alice")
        wf.transition(fid, "confirmed", actor="alice")
        wf.assign(fid, "bob")
        assert wf.get(fid)["workflow_status"] == "assigned"
        wf.set_severity(fid, "critical", reason="public exploit")
        wf.set_remediation(fid, "remove CNAME")
        wf.comment(fid, "bob", "working on it")
        tl = wf.timeline(fid)
        assert any(e["event"] == "transition" for e in tl)
        assert wf.comments(fid)[0]["author"] == "bob"
        board = wf.board()
        assert "assigned" in board
        try:
            wf.transition(fid, "new")  # assigned -> new invalid
            assert False
        except WorkflowError:
            pass
        db.close()


# ---- Module 9: logging ----
def test_structured_logging_and_audit_rotation():
    d = tempfile.mkdtemp()
    log = StructuredLogger("t", Path(d) / "app.log")
    log.info("scan_start", root="example.com")
    log.error("boom", code=1)
    log.close()
    assert (Path(d) / "app.log").exists()
    audit = AuditLog(Path(d) / "audit.jsonl", max_bytes=1, backup_count=2)
    audit.write("one")
    audit.write("two")
    assert audit.count() >= 1  # rotated but readable


# ---- Module 10: config profiles ----
def test_config_profiles():
    cfg = load_config(Path(__file__).resolve().parent.parent / "scanner" / "config.yaml")
    with tempfile.TemporaryDirectory() as d:
        out = export_config(cfg, Path(d) / "out.yaml")
        assert load_config(out).settings.concurrency == cfg.settings.concurrency
        assert backup_config(out).endswith(".yaml") or ".bak" in backup_config(out)
    data = cfg.model_dump()
    fast = apply_profile(data, "fast", "scan")
    assert fast["settings"]["concurrency"] == 200
    passive = apply_profile(data, "passive-audit", "environment")
    assert passive["settings"]["passive_only"] is True


# ---- Module 11: fingerprints ----
def test_fingerprint_validation_and_version():
    good = FingerprintDB.build("Test", "test.io", "gone", 404, "high")
    assert good.validate() == []
    bad = Fingerprint("X", "", "", None, "ultra")
    assert bad.validate()
    db = FingerprintDB([good])
    assert db.validate_all() == {}
    assert db.version() == "1.0"


# ---- Module 7: reporting ----
def test_executive_and_comparison():
    with tempfile.TemporaryDirectory() as d:
        report = Report(d)
        results = [{"subdomain": "a.github.io", "final_target": "a.github.io",
                    "matched_service": "GitHub Pages", "status": "vulnerable",
                    "confidence": "high", "http_status": 404, "evidence": "x",
                    "risk": {"severity": "high"}}]
        path = report.save_executive(["example.com"], results, 1.0)
        assert "Executive Summary" in Path(path).read_text(encoding="utf-8")
        cmp = report.compare(results, results + [{"subdomain": "b.github.io",
                            "status": "vulnerable", "matched_service": "GitHub Pages",
                            "risk": {"severity": "high"}}])
        assert "b.github.io" in cmp["new_takeover_risk"]


# ---- Module 8: monitoring scheduler ----
def test_scheduler():
    with tempfile.TemporaryDirectory() as d:
        s = ScanScheduler(d)
        s.schedule("example.com", 1)
        assert s.due() == []  # not yet
        s.data["example.com"]["next_run"] = time.time() - 1
        assert s.due() == ["example.com"]
        s.unschedule("example.com")
        assert s.next_run("example.com") is None


# ---- Module 3: dashboard ----
def test_dashboard_sections():
    with tempfile.TemporaryDirectory() as d:
        db = _db(d)
        _seed(db)
        html = web.render(db)
        assert "sevChart" in html and "a.github.io" in html
        for section in ("findings", "scans", "assets", "reports", "users", "roles"):
            assert f'id="{section}"' in html
        db.close()


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("All Phase 5 tests passed.")