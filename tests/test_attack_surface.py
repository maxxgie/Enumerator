import os
import tempfile

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.recon.attack_surface import AttackSurfaceEngine, dedupe, normalize


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/surface.db")
    pid = db.create_program("p")
    return db, pid


def test_schema_version_is_30():
    assert SCHEMA_VERSION == "41"


def test_normalize_canonical():
    assert normalize("Example.COM.")["value"] == "example.com"
    assert normalize("Example.COM.", "domain")["type"] == "domain"
    assert normalize("https://a.example.com/x", "url")["value"] == \
        "https://a.example.com/x"
    try:
        normalize("x", "bogus")
        raise AssertionError()
    except ValueError:
        pass


def test_dedupe_by_kind_asset_value_source():
    rows = [
        {"kind": "dns", "asset_value": "a.example.com", "value": "1.1.1.1",
         "source": "ct"},
        {"kind": "dns", "asset_value": "a.example.com", "value": "1.1.1.1",
         "source": "ct"},
        {"kind": "dns", "asset_value": "a.example.com", "value": "2.2.2.2",
         "source": "ct"},
    ]
    out = dedupe(rows)
    assert len(out) == 2


def test_picture_complete_and_source_attributed():
    db, pid = _db()
    db.upsert_target(pid, "a.example.com", type_="subdomain")
    db.record_intel(pid, "a.example.com", "dns", source="ct", confidence=80,
                    data={"value": "1.1.1.1"})
    db.record_intel(pid, "a.example.com", "tech", source="http",
                    confidence=60, data={"name": "nginx"})
    engine = AttackSurfaceEngine.for_program(db, pid)
    pic = engine.picture(pid, "a.example.com")
    assert pic["program_id"] == pid
    assert len(pic["records"]) == 2
    assert all(r["source"] for r in pic["records"])
    assert pic["assets"] and pic["graph"] is not None
    assert "changes" in pic and "scores" in pic
    assert pic["entry_points"] == []
    db.close()


def test_entry_points_ranked_by_surface_signals():
    from scanner.platform.recon.attack_surface import rank_entry_points

    db, pid = _db()
    db.record_intel(pid, "a.example.com", "url", source="crawl",
                    confidence=90,
                    data={"value": "https://a.example.com/admin/users"})
    db.record_intel(pid, "a.example.com", "url", source="crawl",
                    confidence=90,
                    data={"value": "https://a.example.com/about"})
    db.record_intel(pid, "a.example.com", "api", source="js",
                    confidence=50,
                    data={"value": "https://a.example.com/api/orders"})
    engine = AttackSurfaceEngine.for_program(db, pid)
    pic = engine.picture(pid, "a.example.com")
    ranked = rank_entry_points(pic["records"], pic["assets"])
    assert ranked == pic["entry_points"]
    values = [r["value"] for r in ranked]
    assert values.index("https://a.example.com/admin/users") < \
        values.index("https://a.example.com/about")
    top = ranked[0]
    assert top["signals"]
    assert top["score"] > ranked[-1]["score"]
    db.close()


def test_api_intelligence_records_and_picture():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    db.record_intel(pid, "a.example.com", "dns", source="ct", confidence=80,
                    data={"value": "1.1.1.1"})
    auth = Auth(db)
    auth.create_user("as", "as@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "as")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/intelligence/records?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and len(body["records"]) == 1
    status, body = api.handle(
        "GET", f"/api/intelligence/picture?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["program_id"] == pid
    status, body = api.handle(
        "GET", f"/api/intelligence/scores?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and "scores" in body
    db.close()