"""Phase 7 test suite — enterprise maturity upgrades.

Covers worker coordination, secrets, auth extensions, findings SLA/evidence,
alert rules, fingerprint stats, reporting platform, trends, tenancy, asset
intelligence, AI tuning, ops center, CLI utils, SBOM, perf, API and dashboard.
All offline / stdlib + existing deps.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.core.db import Database
from scanner.core.tenancy import TenantManager
from scanner.platform.ai.aituning import AITuner
from scanner.platform.api.api import create_app
from scanner.platform.auth.auth import Auth
from scanner.platform.auth.secrets import (
    SecretManager,
    decrypt_file,
    derive_key,
    encrypt_file,
    generate_key,
)
from scanner.platform.infra.ops import OpsCenter
from scanner.platform.infra.perf import TTLCache, benchmark, profile_memory, stress_test
from scanner.platform.infra.workers import ScanCoordinator, ScanLock, WorkerRegistry
from scanner.platform.misc.cliutil import (
    CLIError,
    CLIHistory,
    JSONOutput,
    diagnostics,
    theme,
)
from scanner.platform.ops.sbom import SBOM
from scanner.reporting.fpstats import FingerprintStats
from scanner.reporting.report import Report
from scanner.reporting.reporting import ReportPlatform
from scanner.reporting.trends import TrendAnalyzer
from scanner.risk.alerts import AlertEngine
from scanner.risk.assetext import AssetIntelligence
from scanner.risk.findings import FindingWorkflow
from scanner.verify.fingerprints import Fingerprint, FingerprintDB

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


def test_worker_registry_and_lock():
    d = tempfile.mkdtemp()
    db = _db(d)
    reg = WorkerRegistry(db)
    reg.register("w1", "host1", capacity=2)
    reg.heartbeat("w1", "busy", load=1)
    assert reg.status("w1")["status"] == "busy"
    assert reg.load_balance() == "w1"
    lock = ScanLock(db)
    assert lock.acquire("example.com") is True
    assert lock.acquire("example.com") is False
    lock.release("example.com")
    coord = ScanCoordinator(db)
    assert coord.start("example.com") is True
    coord.request_cancel("example.com")
    assert coord.is_cancelled("example.com") is True
    coord.finish("example.com")
    assert coord.is_cancelled("example.com") is False
    db.close()


def test_secrets_vault_and_files():
    d = tempfile.mkdtemp()
    sm = SecretManager(Path(d) / "vault.json")
    sm.set_secret("smtp", "hunter2")
    assert sm.get_secret("smtp") == "hunter2"
    assert "smtp" in sm.list_keys()
    key, _ = derive_key("passphrase")
    src = Path(d) / "a.txt"
    src.write_text("data", encoding="utf-8")
    enc = encrypt_file(src, Path(d) / "a.enc", key)
    dec = decrypt_file(enc, Path(d) / "b.txt", key)
    assert Path(dec).read_text(encoding="utf-8") == "data"


def test_auth_key_lifecycle_and_history():
    d = tempfile.mkdtemp()
    db = _db(d)
    auth = Auth(db)
    auth.create_user("alice", "a@example.com", STRONG, role="admin")
    key = auth.create_api_key("alice", ["scan:run"])
    assert auth.key_scopes(key) == ["scan:run"]
    assert auth.authenticate_key(key) is not None
    rotated = auth.rotate_api_key("alice", ["scan:run"])
    assert auth.authenticate_key(key) is None
    assert auth.authenticate_key(rotated) is not None
    auth.login("alice", STRONG, ip="1.1.1.1", user_agent="ua")
    assert auth.detect_anomaly("alice", "9.9.9.9", "ua2") is True
    assert auth.login_history("alice")
    for _ in range(6):
        auth.login("alice", STRONG)
    assert len(auth.list_sessions("alice")) <= auth.max_sessions
    db.close()


def test_findings_sla_evidence_workflow():
    d = tempfile.mkdtemp()
    db = _db(d)
    fid = _seed_finding(db)
    wf = FindingWorkflow(db)
    wf.set_due(fid, "2020-01-01T00:00:00+00:00")
    assert wf.get(fid)["sla_state"] == "breached"
    wf.escalate(fid)
    assert wf.get(fid)["escalated"] is True
    wf.accept_risk(fid, reason="accepted")
    assert wf.get(fid)["risk_accepted"] is True
    wf.attach_evidence(fid, "shot.png", "/tmp/shot.png", "abc")
    assert wf.evidence(fid)[0]["version"] == 1
    wf.apply_template(fid, "takeover")
    assert wf.get(fid)["severity"] == "high"
    db.close()


def test_alert_rules_suppression_dedup():
    d = tempfile.mkdtemp()
    db = _db(d)
    eng = AlertEngine(db)
    eng.create_rule("new-rule", {"kind": "new"}, severity="critical",
                    group="g1", dedup_key="k1", owner="secops")
    a = eng.evaluate_event({"kind": "new", "host": "x.github.io"})
    assert a and a[0]["severity"] == "critical" and a[0]["owner"] == "secops"
    dup = eng.evaluate_event({"kind": "new", "host": "y.github.io"})
    assert dup == []
    eng.set_suppression("new-rule", True)
    assert eng.evaluate_event({"kind": "new", "host": "z.github.io"}) == []
    assert eng.analytics()["total"] >= 1
    db.close()


def test_fingerprint_stats_conflicts_quality_rollback():
    d = tempfile.mkdtemp()
    db = _db(d)
    fpdb = FingerprintDB([
        Fingerprint("GitHub Pages", "github.io", "There isn't a page",
                    404, "high", version="1.0"),
        Fingerprint("S3", "s3.amazonaws.com", "NoSuchBucket", 404, "high"),
    ])
    st = FingerprintStats(fpdb, db, Path(d) / "snaps")
    assert st.stats()["total"] == 2
    assert st.quality(fpdb.fingerprints[0])["score"] >= 20
    st.change("S3", Fingerprint("S3", "s3.amazonaws.com", "NoSuchBucket2",
                                404, "high", version="2.0"))
    assert "S3" in [f.service for f in fpdb.fingerprints]
    st.rollback("S3")
    assert st.history("S3")
    db.close()


def test_reporting_schedule_sign_encrypt():
    d = tempfile.mkdtemp()
    db = _db(d)
    rep = Report(Path(d) / "reports")
    rp = ReportPlatform(rep, db)
    rp.schedule("nightly", 3600)
    assert "nightly" in rp.schedules()
    rp.set_branding("ACME", "#000")
    assert rp.branding()["name"] == "ACME"
    f = Path(d) / "r.json"
    f.write_text("{}", encoding="utf-8")
    rid = db.add_report_meta(str(f), "json")
    rp.approve(rid, "boss")
    rp.sign(rid)
    assert rp.verify_signature(rid) is True
    rp.encrypt(rid, generate_key())
    db.close()


def test_trends_baseline_health_sla():
    d = tempfile.mkdtemp()
    ta = TrendAnalyzer(d)
    ta.set_baseline("example.com", [{"status": "vulnerable"}])
    cmp = ta.compare_baseline("example.com", [{"status": "vulnerable"},
                                              {"status": "vulnerable"}])
    assert cmp["confirmed_delta"] == 1
    ta.record("example.com", [{"status": "vulnerable"}])
    assert ta.trend("example.com")
    ta.record_health(False, "boom")
    ta.record_health(True)
    assert ta.health()["recovered"] is True
    assert "availability" in ta.sla()


def test_tenancy_quotas_export_import():
    d = tempfile.mkdtemp()
    db = _db(d)
    tm = TenantManager(db)
    tm.create("acme", quotas={"scans": 2})
    assert tm.check_quota("acme", "scans", 2) is True
    tm.record_usage("acme", "scans", 5)
    assert tm.check_quota("acme", "scans", 2) is False
    data = tm.export("acme")
    tm.import_({"name": "acme2", **{k: v for k, v in data.items()
                                    if k != "name"}})
    assert tm.audit_report("acme2")["tenant"] == "acme2"
    db.close()


def test_asset_intelligence():
    d = tempfile.mkdtemp()
    ai = AssetIntelligence(d)
    ai.set_lifecycle("a.github.io", "active")
    ai.record_seen("a.github.io", "GitHub Pages", "high")
    ai.verify_ownership("a.github.io", "dns")
    ai.add_compliance("a.github.io", "pci")
    assert ai.search("github")[0]["host"] == "a.github.io"
    assert ai.analytics()["ownership_verified"] == 1


def test_ai_tuning():
    d = tempfile.mkdtemp()
    from scanner.platform.ai.ai import AI
    at = AITuner(AI(), d)
    at.configure(model="local")
    at.set_prompt("summarize", "Summarize {n} findings")
    assert "3" in at.render_prompt("summarize", n=3)
    assert at.confidence("risk of takeover") > 0
    assert at.validate_output("")["ok"] is False
    at.summarize([{"status": "vulnerable", "subdomain": "a.github.io",
                   "final_target": "a.github.io", "matched_service": "GitHub Pages",
                   "risk": {"severity": "high"}}])
    assert at.usage()["total"] == 1
    assert at.audit_log()


def test_ops_center():
    d = tempfile.mkdtemp()
    db = _db(d)
    ops = OpsCenter(db, Path(d) / "config.yaml", d)
    assert "database" in ops.health()
    ops.set_flag("beta", True)
    assert ops.flag("beta") is True
    ops.set_maintenance(True, "maint")
    assert ops.is_maintenance() is True
    calls = {"n": 0}
    ops.register_task("t", lambda: calls.__setitem__("n", calls["n"] + 1),
                      interval=0.01)
    ops.start_task("t")
    import time
    time.sleep(0.05)
    ops.stop_task("t")
    assert ops.task_status()[0]["runs"] >= 1
    ops.announce("hello")
    assert ops.announcements()
    ops.apply_upgrade("0.6")
    assert ops.current_version() == "0.6"
    bundle = ops.diagnostics_bundle(Path(d) / "diag.zip")
    assert Path(bundle).exists()
    db.close()


def test_cli_utils():
    d = tempfile.mkdtemp()
    h = CLIHistory(Path(d) / "h.jsonl")
    h.record("scan", {"root": "x"})
    assert h.tail()[0]["command"] == "scan"
    assert theme("dark")["primary"]
    err = CLIError("bad", "msg")
    assert err.to_dict()["error"]["code"] == "bad"
    JSONOutput(True).emit({"a": 1})
    assert "python" in diagnostics()


def test_sbom_and_supply_chain():
    sb = SBOM()
    assert sb.generate()["bomFormat"] == "CycloneDX"
    assert sb.audit()["total_components"] >= 1
    checks = sb.supply_chain_checks("requirements.txt")
    assert "ok" in checks


def test_perf_cache_benchmark_stress():
    c = TTLCache(maxsize=2, ttl_seconds=60)
    c.set("a", 1)
    assert c.get("a") == 1
    c.set("b", 2)
    c.set("c", 3)
    assert c.get("a") is None
    assert benchmark(lambda: None, 10)["iterations"] == 10
    assert "current_mb" in profile_memory(lambda: None)
    assert stress_test(lambda: None, workers=2, per_worker=5)["total"] == 10


def test_api_and_dashboard():
    d = tempfile.mkdtemp()
    db = _db(d)
    auth = Auth(db)
    app = create_app(db, auth)
    assert app.title
    from scanner.reporting import web
    html = web.render(db)
    assert "Risk Heatmap" in html and "data-theme" in html
    db.close()