import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.intel.tech_engine import TechEngine


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/tech.db")
    pid = db.create_program("p")
    return db, pid


def test_schema_version_is_26():
    assert SCHEMA_VERSION == "32"


def test_detect_framework_and_version():
    db, pid = _db()
    engine = TechEngine.for_program(db, pid, {"tech": {}})
    hits = engine.detect({"headers": {"Server": "nginx/1.18.0",
                                      "X-Powered-By": "Express"},
                          "body": "<div data-reactroot>react 17.0.2</div>"})
    names = {h["name"] for h in hits}
    assert "Nginx" in names and "Express" in names and "React" in names
    nginx = next(h for h in hits if h["name"] == "Nginx")
    assert nginx["version"] == "1.18.0" and nginx["category"] == "server"
    db.close()


def test_detect_cms_and_cdn():
    db, pid = _db()
    engine = TechEngine.for_program(db, pid, {"tech": {}})
    hits = engine.detect({"headers": {"Server": "cloudflare",
                                      "X-CF-Ray": "abc"},
                          "body": "/wp-content/themes/x"})
    names = {h["name"] for h in hits}
    assert "WordPress" in names and "Cloudflare" in names
    db.close()


def test_strict_version_filters():
    db, pid = _db()
    engine = TechEngine.for_program(db, pid, {"tech": {"strict_version": True}})
    hits = engine.detect({"headers": {"Server": "cloudflare"}})
    assert all(h["version"] for h in hits)
    assert "Cloudflare" not in {h["name"] for h in hits}
    db.close()


def test_risk_and_recommendation_present():
    db, pid = _db()
    engine = TechEngine.for_program(db, pid, {"tech": {}})
    hits = engine.detect({"body": "wp-content wp-includes wordpress 6.2"})
    wp = next(h for h in hits if h["name"] == "WordPress")
    assert wp["risk"] == "high" and wp["recommendation"]
    assert wp["evidence"]
    db.close()


def test_persist_links_assets():
    db, pid = _db()
    aid = db.record_network_asset(pid, "a.example.com", "host")
    engine = TechEngine.for_program(db, pid, {"tech": {}})
    hits = engine.detect_and_store(aid, {"headers": {"Server": "nginx/1.20"}})
    assert hits
    links = [r for r in db.list_tech_assets() if r["asset_id"] == aid]
    assert links and links[0]["name"] == "Nginx"
    techs = db.list_technologies(category="server")
    assert any(t["name"] == "Nginx" for t in techs)
    db.close()


def test_custom_rule():
    db, pid = _db()
    db.create_tech_rule("AcmeCMS", "cms", {"patterns": [r"acme-cms"],
                        "version": r"acme-cms/(\d+\.\d+)"}, "medium",
                        "Review AcmeCMS.")
    engine = TechEngine.for_program(db, pid, {"tech": {}})
    hits = engine.detect({"body": "powered by acme-cms/3.1"})
    acme = next(h for h in hits if h["name"] == "AcmeCMS")
    assert acme["version"] == "3.1" and acme["risk"] == "medium"
    db.close()


def test_api_tech():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    aid = db.record_network_asset(pid, "a.example.com", "host")
    TechEngine.for_program(db, pid, {"tech": {}}).detect_and_store(
        aid, {"headers": {"Server": "nginx/1.20"}})
    auth = Auth(db)
    auth.create_user("tc", "tc@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "tc")).scalar_one()
    api = API(db, auth)
    status, body = api.handle("GET", "/api/tech", {"X-API-Key": key}, None)
    assert status == 200 and any(t["name"] == "Nginx"
                                 for t in body["tech"])
    status, body = api.handle(
        "GET", f"/api/tech?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["tech"]
    db.close()