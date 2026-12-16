"""Phase 4 test suite — SQLAlchemy DB, passlib auth/RBAC, orgs, FastAPI API, integrations, AI, dashboard, worker."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.core.db import Database
from scanner.core.orgs import Orgs
from scanner.platform.ai.ai import AI
from scanner.platform.api.api import API, create_app
from scanner.platform.auth.auth import Auth, hash_password, verify_password
from scanner.platform.infra.worker import Worker
from scanner.platform.ops.integrations import Integrations
from scanner.reporting import web


class _Audit:
    def __init__(self):
        self.events = []

    def write(self, event, **f):
        self.events.append((event, f))


def test_db_persistence():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        did = db.upsert_domain("example.com", owner="team")
        sid = db.record_scan(did, {"total": 3, "confirmed": 1, "manual": 1, "elapsed": 1.0},
                             "2026-01-01T00:00:00Z")
        db.record_finding(sid, {"subdomain": "a.github.io", "matched_service": "GitHub Pages",
                                "final_target": "a.github.io", "status": "vulnerable",
                                "confidence": "high", "http_status": 404,
                                "evidence": "x", "risk": {"severity": "high"}})
        db.upsert_subdomain(did, {"subdomain": "a.github.io", "cname_chain": ["a.github.io"],
                                  "matched_service": "GitHub Pages", "status": "vulnerable",
                                  "risk": {"severity": "high"}})
        stats = db.stats()
        assert stats["domains"] == 1 and stats["confirmed"] == 1
        assert db.severity_distribution().get("high") == 1
        assert db.provider_distribution().get("GitHub Pages") == 1
        assert len(db.list_findings()) == 1
        db.close()


def test_auth_rbac():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        auth = Auth(db)
        auth.create_user("alice", "a@x.com", "Str0ng!Passw0rd", role="admin")
        assert auth.has_permission("admin", "scan:run")
        assert not auth.has_permission("viewer", "scan:run")
        user = db.user_by_key(_first_key(db))
        assert user is not None and user.role == "admin"
        stored = hash_password("secret")
        assert verify_password("secret", stored)
        assert not verify_password("wrong", stored)
        token = auth.login("alice", "Str0ng!Passw0rd")
        assert token and auth.decode_token(token)["sub"] == "alice"
        db.close()


def _first_key(db):
    from sqlalchemy import select

    from scanner.core.db import User
    with db.session() as s:
        return s.execute(select(User.api_key).where(User.username == "alice")).scalar_one()


def test_dashboard_route():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        auth = Auth(db)
        auth.create_user("alice", "a@x.com", "Str0ng!Passw0rd", role="admin")
        app = create_app(db, auth)
        from fastapi.testclient import TestClient
        client = TestClient(app)
        r = client.get("/dashboard")
        assert r.status_code == 401
        r = client.get("/dashboard", headers={"X-API-Key": _first_key(db)})
        assert r.status_code == 200 and "Subdomain" in r.text
        db.close()


def test_orgs():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        orgs = Orgs(db)
        oid = orgs.create_org("ACME")
        tid = orgs.create_team(oid, "sec")
        orgs.create_project(oid, "proj", "example.com")
        orgs.add_member(tid, "alice", "operator")
        assert len(orgs.projects_for_org(oid)) == 1
        db.close()


def test_api_router_and_app():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        auth = Auth(db)
        auth.create_user("bob", "b@x.com", "Str0ng!Passw0rd", role="viewer")
        from sqlalchemy import select

        from scanner.core.db import User
        with db.session() as s:
            key = s.execute(select(User.api_key).where(User.username == "bob")).scalar_one()
        api = API(db, auth)
        assert api.handle("GET", "/api/stats", {}, None)[0] == 401
        code, payload = api.handle("GET", "/api/stats", {"X-API-Key": key}, None)
        assert code == 200 and "domains" in payload
        assert api.handle("GET", "/api/nope", {"X-API-Key": key}, None)[0] == 404
        app = create_app(db, auth)
        assert app.title.startswith("Subdomain Takeover")
        db.close()


def test_integrations():
    with tempfile.TemporaryDirectory() as d:
        audit = _Audit()
        integ = Integrations({"settings": {"report_dir": d}}, audit)
        t = integ.file_ticket("jira", {"subdomain": "a.github.io", "matched_service": "GitHub Pages",
                                       "final_target": "a.github.io", "evidence": "x",
                                       "risk": {"severity": "high"}})
        assert t["system"] == "jira"
        ev = integ.to_siem({"subdomain": "a.github.io", "matched_service": "GitHub Pages",
                            "risk": {"severity": "high"}})
        assert ev["event"] == "subdomain_takeover"


def test_ai_fallback():
    ai = AI({})
    assert not ai.enabled()
    findings = [{"subdomain": "a.github.io", "status": "vulnerable",
                 "matched_service": "GitHub Pages", "final_target": "a.github.io",
                 "risk": {"severity": "high", "priority": 90}}]
    assert "confirmed" in ai.summarize(findings)
    assert ai.prioritize(findings)[0]["subdomain"] == "a.github.io"


def test_dashboard_render():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        did = db.upsert_domain("example.com")
        sid = db.record_scan(did, {"total": 1, "confirmed": 1, "manual": 0, "elapsed": 1.0},
                             "2026-01-01T00:00:00Z")
        db.record_finding(sid, {"subdomain": "a.github.io", "matched_service": "GitHub Pages",
                                "final_target": "a.github.io", "status": "vulnerable",
                                "confidence": "high", "http_status": 404, "evidence": "x",
                                "risk": {"severity": "high"}})
        out = web.save(db, str(Path(d) / "dash.html"))
        html = Path(out).read_text(encoding="utf-8")
        assert "Chart" in html and "a.github.io" in html
        db.close()


def test_worker_queue():
    with tempfile.TemporaryDirectory() as d:
        db = Database(Path(d) / "t.db")
        db.enqueue_job("example.com")

        async def runner(root):
            return [{"subdomain": "a.github.io", "status": "vulnerable"}]

        w = Worker(db, runner, worker_id="w1")
        assert w.run_once() is True
        assert w.run_once() is False
        db.close()


if __name__ == "__main__":
    test_db_persistence()
    test_auth_rbac()
    test_orgs()
    test_api_router_and_app()
    test_integrations()
    test_ai_fallback()
    test_dashboard_render()
    test_worker_queue()
    print("All Phase 4 tests passed.")