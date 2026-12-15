import os
import re
import tempfile
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from scanner.core.config import load_config
from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.quality import RetentionEngine, SecurityQualityAudit


def _db():
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    db = Database(tempfile.mkdtemp() + "/quality.db")
    return db


def _old_scan(db, pid):
    old = (datetime.now(UTC) - timedelta(days=400)).isoformat()
    sid = db.record_scan(0, {"total": 1}, old, program_id=pid)
    db.record_finding(sid, {"subdomain": "old.example.com",
                            "status": "vulnerable", "class": "xss",
                            "risk": {"severity": "high"}}, program_id=pid)
    return sid


def test_schema_version_is_30():
    assert SCHEMA_VERSION == "41"


def test_docs_schema_version_current():
    docs = Path(__file__).parent.parent / "docs"
    v = SCHEMA_VERSION
    assert f"schema v{v}" in (docs / "FEATURES.md").read_text(encoding="utf-8")
    assert f"Current version: `{v}`" in (
        docs / "UPGRADE.md").read_text(encoding="utf-8")
    assert f'SCHEMA_VERSION` is `"{v}"`' in (
        docs / "vulnerability_research_engine.md").read_text(encoding="utf-8")


def _norm_dep(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def test_requirements_lock_covers_pyproject_dependencies():
    root = Path(__file__).parent.parent
    with open(root / "pyproject.toml", "rb") as fh:
        deps = tomllib.load(fh)["project"]["dependencies"]
    lock_names = set()
    for line in (root / "requirements.lock").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        name = re.split(r"[\[<>=!~; ]", line, maxsplit=1)[0]
        lock_names.add(_norm_dep(name))
    missing = {_norm_dep(re.split(r"[\[<>=!~; ]", dep, maxsplit=1)[0])
               for dep in deps} - lock_names
    assert not missing, f"requirements.lock missing pyproject deps: {sorted(missing)}"


def test_quality_audit_runs():
    db = _db()
    pid = db.create_program("p")
    cfg = load_config("scanner/config.yaml")
    report = SecurityQualityAudit.for_program(db, pid, cfg).run()
    assert report["controls"]
    areas = {c["area"] for c in report["controls"]}
    assert {"auth", "crypto", "audit", "scope", "rate", "input",
            "errors", "retention", "supply_chain"}.issubset(areas)
    assert isinstance(report["ok"], bool)
    db.close()


def test_legal_hold_crud():
    db = _db()
    pid = db.create_program("p")
    hid = db.add_legal_hold(pid, "litigation")
    assert db.is_legal_hold(pid)
    assert db.held_program_ids() == [pid]
    assert db.list_legal_holds(pid)[0]["reason"] == "litigation"
    assert db.remove_legal_hold(hid)
    assert not db.is_legal_hold(pid)
    db.close()


def test_purge_skips_held_program():
    db = _db()
    held = db.create_program("held")
    free = db.create_program("free")
    _old_scan(db, held)
    _old_scan(db, free)
    db.add_legal_hold(held, "hold")
    result = RetentionEngine(db).purge(365, legal_hold=True)
    assert held in result["held_programs"]
    # held program's scan survives; free program's scan is purged
    assert db.list_scans(program_id=held)
    assert not db.list_scans(program_id=free)
    db.close()


def test_purge_without_hold_removes_all():
    db = _db()
    pid = db.create_program("p")
    _old_scan(db, pid)
    db.add_legal_hold(pid, "hold")
    result = RetentionEngine(db).purge(365, legal_hold=False)
    assert result["held_programs"] == []
    assert not db.list_scans(program_id=pid)
    db.close()


def test_api_quality_and_hold():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db = _db()
    pid = db.create_program("p")
    auth = Auth(db)
    auth.create_user("qu", "qu@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "qu")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "GET", f"/api/quality?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["controls"]
    status, body = api.handle(
        "POST", "/api/quality/hold", {"X-API-Key": key},
        {"program_id": pid, "reason": "api"})
    assert status == 201 and body["hold_id"]
    assert db.is_legal_hold(pid)
    db.close()


def _api_key(db, username="qu2"):
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.auth.auth import Auth

    auth = Auth(db)
    auth.create_user(username, f"{username}@example.com",
                     "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == username)).scalar_one()
    return auth, key


def test_api_members_listing_and_hold_release_legacy():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API

    db = _db()
    pid = db.create_program("p")
    auth, key = _api_key(db)
    api = API(db, auth)
    with db.session() as s:
        uid = s.execute(select(User.id).where(
            User.username == "qu2")).scalar_one()
    db.add_program_member(pid, uid, "lead")
    status, body = api.handle(
        "GET", f"/api/programs/{pid}/members", {"X-API-Key": key}, None)
    assert status == 200
    assert body["members"] == [{"id": body["members"][0]["id"],
                                "user_id": uid, "role": "lead"}]
    hid = db.add_legal_hold(pid, "litigation")
    status, body = api.handle(
        "GET", f"/api/quality/holds?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["holds"][0]["id"] == hid
    status, body = api.handle(
        "DELETE", f"/api/quality/holds/{hid}", {"X-API-Key": key}, None)
    assert status == 200 and body == {"released": True, "hold_id": hid}
    assert not db.is_legal_hold(pid)
    # Soft release: the row stays for audit with who/when stamped.
    holds = db.list_legal_holds(pid)
    assert holds[0]["released_at"] and holds[0]["released_by"] == "qu2"
    assert holds[0]["active"] is False
    status, _ = api.handle(
        "DELETE", f"/api/quality/holds/{hid}", {"X-API-Key": key}, None)
    assert status == 404
    db.close()


def test_api_members_listing_and_hold_release_fastapi():
    from fastapi.testclient import TestClient

    from scanner.platform.api.api import create_app

    db = _db()
    pid = db.create_program("p")
    auth, key = _api_key(db, "qu3")
    db.add_program_member(pid, 1, "researcher")
    hid = db.add_legal_hold(pid, "litigation")
    client = TestClient(create_app(db, auth))
    headers = {"X-API-Key": key}
    r = client.get(f"/programs/{pid}/members", headers=headers)
    assert r.status_code == 200
    assert r.json()["members"][0]["role"] == "researcher"
    r = client.get(f"/quality/holds?program_id={pid}", headers=headers)
    assert r.status_code == 200
    assert r.json()["holds"][0]["id"] == hid
    r = client.delete(f"/quality/holds/{hid}", headers=headers)
    assert r.status_code == 200 and r.json()["released"] is True
    assert not db.is_legal_hold(pid)
    holds = db.list_legal_holds(pid)
    assert holds[0]["released_at"] and holds[0]["released_by"] == "qu3"
    assert holds[0]["active"] is False
    r = client.delete(f"/quality/holds/{hid}", headers=headers)
    assert r.status_code == 404
    db.close()


def test_settings_screen_covers_all_settings_fields():
    from scanner.core.config import Settings
    from scanner.gui_server import SECRET_NOTIFY_KEYS

    tsx = (Path(__file__).parent.parent / "gui" / "src" / "components"
           / "SettingsScreen.tsx").read_text(encoding="utf-8")
    model_keys = set(Settings.model_fields)
    # 'notify' is edited via its dotted secret sub-keys, not a bare field.
    for name in sorted(model_keys - {"notify"}):
        assert f"'{name}'" in tsx, \
            f"Settings.{name} missing from SettingsScreen.tsx"
    for sub in SECRET_NOTIFY_KEYS:
        assert f"'notify.{sub}'" in tsx, \
            f"notify.{sub} missing from SettingsScreen.tsx"
    literal_keys = set(re.findall(r"key:\s*'([^']+)'", tsx))
    allowed = model_keys | {f"notify.{s}" for s in SECRET_NOTIFY_KEYS}
    assert literal_keys <= allowed, (
        f"unknown field keys in SettingsScreen.tsx: "
        f"{sorted(literal_keys - allowed)}")


def test_legal_hold_soft_release_audit_trail():
    db = _db()
    pid = db.create_program("p")
    hid = db.add_legal_hold(pid, "litigation")
    assert db.is_legal_hold(pid)
    assert pid in db.held_program_ids()
    assert db.remove_legal_hold(hid, released_by="alice") is True
    assert not db.is_legal_hold(pid)
    assert pid not in db.held_program_ids()
    # Row retained for audit; a second release is a no-op (first stamp wins).
    assert db.remove_legal_hold(hid, released_by="bob") is False
    holds = db.list_legal_holds(pid)
    assert len(holds) == 1
    assert holds[0]["released_by"] == "alice"
    assert holds[0]["released_at"]
    assert holds[0]["active"] is False
    db.close()


def test_legal_hold_columns_added_to_existing_db():
    import sqlite3

    path = tempfile.mkdtemp() + "/old.db"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE legal_holds (id INTEGER PRIMARY KEY,"
                 " program_id INTEGER NOT NULL, asset_value TEXT,"
                 " reason TEXT, created_at TEXT)")
    conn.execute("INSERT INTO legal_holds VALUES (1, 7, NULL, 'old',"
                 " '2020-01-01T00:00:00+00:00')")
    conn.commit()
    conn.close()
    db = Database(path)
    assert db.is_legal_hold(7)
    assert db.remove_legal_hold(1, released_by="carol") is True
    row = db.list_legal_holds(7)[0]
    assert row["released_by"] == "carol" and row["active"] is False
    db.close()