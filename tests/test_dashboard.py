import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.reporting.dashboard import PAGES, index, page, render_page, risk_score


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/dash.db")
    pid = db.create_program("p")
    return db, pid


def _seed(db, pid):
    sid = db.record_scan(0, {"total": 2}, "2026-01-01T00:00:00Z",
                         program_id=pid)
    db.record_finding(sid, {"subdomain": "a.example.com",
                            "status": "vulnerable", "class": "xss",
                            "risk": {"severity": "critical"}}, program_id=pid)
    db.record_finding(sid, {"subdomain": "b.example.com",
                            "status": "vulnerable", "class": "rce",
                            "risk": {"severity": "high"}}, program_id=pid)
    db.upsert_target(pid, "api.example.com", type_="subdomain", criticality=3)
    db.record_network_exposure(pid, "api.example.com", "open_port",
                               severity="high", score=50)


def test_schema_unchanged():
    assert SCHEMA_VERSION == "41"


def test_pages_registry_complete():
    for name in ("overview", "programs", "assets", "recon", "endpoints",
                 "technologies", "apis", "findings", "evidence", "reports",
                 "kb", "settings", "parameters"):
        assert name in PAGES


def test_risk_score_explainable():
    db, pid = _db()
    _seed(db, pid)
    rs = risk_score(db, pid)
    assert 0 <= rs.score <= 100
    assert rs.level in {"critical", "high", "medium", "low", "informational"}
    factors = {f["factor"]: f for f in rs.factors}
    # critical(40) + high(25) severity points
    assert factors["finding_severity"]["points"] == 65
    # criticality 3 * weight 5
    assert factors["asset_criticality"]["points"] == 15
    # 1 exposure * weight 8
    assert factors["exposure"]["points"] == 8
    assert rs.score == min(100, 65 + 15 + 8)
    db.close()


def test_page_read_model_and_pagination():
    db, pid = _db()
    _seed(db, pid)
    model = page(db, pid, "findings", "admin", limit=1)
    assert model["page"] == "findings"
    assert model["total"] == 2
    assert len(model["rows"]) == 1
    assert model["offset"] == 0
    # search filters
    hit = page(db, pid, "findings", "admin", search="critical")
    assert hit["total"] == 1
    db.close()


def test_rbac_denies_settings_for_viewer():
    db, pid = _db()
    _seed(db, pid)
    # viewer can read findings
    assert page(db, pid, "findings", "viewer")["rows"]
    # viewer cannot open settings (admin-only)
    try:
        page(db, pid, "settings", "viewer")
        raise AssertionError("expected PermissionError")
    except PermissionError:
        pass
    # admin can
    assert page(db, pid, "settings", "admin")["page"] == "settings"
    db.close()


def test_index_allowed_flags():
    viewer = {p["name"]: p["allowed"] for p in index("viewer")}
    admin = {p["name"]: p["allowed"] for p in index("admin")}
    assert viewer["findings"] and not viewer["settings"]
    assert admin["settings"]


def test_render_page_html():
    db, pid = _db()
    _seed(db, pid)
    html = render_page(db, pid, "overview", "admin")
    assert "<table" in html and "Overview" in html
    db.close()


def test_api_dashboard():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    _seed(db, pid)
    auth = Auth(db)
    auth.create_user("du", "du@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "du")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/dashboard?program_id={pid}&page=findings",
        {"X-API-Key": key}, None)
    assert status == 200 and body["page"] == "findings"
    assert body["total"] == 2
    status, body = api.handle(
        "GET", "/api/dashboard?page=bogus", {"X-API-Key": key}, None)
    assert status == 404
    db.close()


def test_deep_assessment_page_and_overview_stats():
    from scanner.platform.vuln.deep_assessment import DeepAssessmentEngine

    db, pid = _db()
    assert "deep_assessment" in PAGES
    db.upsert_endpoint_profile(
        pid, "https://shop.example.com/account/update", "POST", {
            "classifications": ["profile"], "auth_required": "yes",
            "params": [{"name": "role", "kind": "role",
                        "location": "hidden", "value_sample": "user"}],
            "risk": "high", "confidence": 80})

    model = page(db, pid, "deep_assessment", "admin")
    assert model["page"] == "deep_assessment"
    assert model["total"] >= 1
    row = model["rows"][0]
    assert row["parameter"] == "role"
    assert row["sink"] == "authorization_decision"
    assert row["source_trust"] == "client_unverified"
    assert row["risk_points"] >= 40

    overview = page(db, pid, "overview", "admin")["rows"][0]
    assert overview["trust_boundaries"] >= 1
    assert overview["high_risk_boundaries"] >= 1
    assert overview["deep_hypotheses"] == 0

    DeepAssessmentEngine.for_program(db, pid).run(record=True)
    overview = page(db, pid, "overview", "admin")["rows"][0]
    assert overview["deep_hypotheses"] >= 1

    html = render_page(db, pid, "deep_assessment", "admin")
    assert "Deep Assessment" in html and "authorization_decision" in html
    db.close()