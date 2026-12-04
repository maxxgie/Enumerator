import json
import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.reporting.analytics import AnalyticsEngine


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/analytics.db")
    pid = db.create_program("p")
    return db, pid


def _seed(db, pid):
    db.upsert_target(pid, "a.example.com", type_="subdomain", criticality=2)
    db.upsert_target(pid, "b.example.com", type_="domain", criticality=1)
    sid = db.record_scan(0, {"total": 2}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    db.record_finding(sid, {"subdomain": "a.example.com",
                            "status": "vulnerable", "class": "xss",
                            "risk": {"severity": "critical"}}, program_id=pid)
    db.record_finding(sid, {"subdomain": "b.example.com",
                            "status": "new", "class": "rce",
                            "risk": {"severity": "high"}}, program_id=pid)
    db.record_network_exposure(pid, "a.example.com", "open_port",
                               severity="high", score=50)


def test_schema_version_is_29():
    assert SCHEMA_VERSION == "32"


def test_aggregate_stores_daily_rows():
    db, pid = _db()
    _seed(db, pid)
    engine = AnalyticsEngine.for_program(db, pid)
    row = engine.aggregate(pid, "2026-01-01")
    assert row["assets"] == 2
    assert row["findings"] == 2
    assert row["confirmed"] == 1
    assert 0 <= row["risk_score"] <= 100
    daily = db.list_analytics_daily(pid)
    assert len(daily) == 1 and daily[0]["date"] == "2026-01-01"
    sev = {r["severity"]: r["count"] for r in db.list_analytics_severity(pid)}
    assert sev["critical"] == 1 and sev["high"] == 1
    db.close()


def test_aggregate_is_idempotent():
    db, pid = _db()
    _seed(db, pid)
    engine = AnalyticsEngine.for_program(db, pid)
    engine.aggregate(pid, "2026-01-02")
    engine.aggregate(pid, "2026-01-02")
    assert len(db.list_analytics_daily(pid)) == 1
    db.close()


def test_summary_metrics():
    db, pid = _db()
    _seed(db, pid)
    engine = AnalyticsEngine.for_program(db, pid)
    engine.aggregate(pid, "2026-01-01")
    summary = engine.summary(pid, "2026-01-01", "2026-12-31")
    assert summary["assets"] == 2
    assert summary["assets_by_type"] == {"subdomain": 1, "domain": 1}
    assert summary["findings"] == 2
    assert summary["findings_by_severity"]["critical"] == 1
    assert summary["confirmation_rate"] == 50.0
    assert summary["risk_trend"] == [summary["daily"][0]["risk_score"]]
    db.close()


def test_trend_and_export():
    db, pid = _db()
    _seed(db, pid)
    engine = AnalyticsEngine.for_program(db, pid)
    engine.aggregate(pid, "2026-01-01")
    trend = engine.trend(pid, "assets", "2026-01-01", "2026-12-31")
    assert trend["series"] == [{"date": "2026-01-01", "value": 2}]
    js = json.loads(engine.export(pid, "json"))
    assert js["daily"][0]["assets"] == 2
    csv_text = engine.export(pid, "csv")
    assert "date,assets,findings,confirmed,risk_score" in csv_text
    try:
        engine.trend(pid, "bogus")
        raise AssertionError()
    except ValueError:
        pass
    db.close()


def test_api_analytics():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    _seed(db, pid)
    auth = Auth(db)
    auth.create_user("an", "an@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "an")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/analytics?program_id={pid}&aggregate=1",
        {"X-API-Key": key}, None)
    assert status == 200 and body["assets"] == 2
    status, body = api.handle(
        "GET", f"/api/analytics?program_id={pid}&metric=assets",
        {"X-API-Key": key}, None)
    assert status == 200 and body["metric"] == "assets"
    status, body = api.handle(
        "GET", f"/api/analytics?program_id={pid}&format=csv",
        {"X-API-Key": key}, None)
    assert status == 200 and "export" in body
    db.close()