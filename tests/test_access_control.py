import asyncio
import json
import os
import tempfile

import httpx

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.access_control import AccessTestingEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/access.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _endpoint(db, pid, method="GET", path="https://example.com/api/items/1",
              params=None):
    return db.add_api_endpoint(pid, method, path, params=params or [],
                               source="crawl")


def _engine(db, pid, handler, **api):
    return AccessTestingEngine.for_program(
        db, pid, {"egress_guard": False,
                  "access": {"request_delay": 0, **api}},
        transport=httpx.MockTransport(handler))


def test_schema_version_remains_18():
    assert SCHEMA_VERSION == "24"


def test_profile_add_encrypts_cookies_and_list_redacts():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    engine = _engine(db, pid, lambda request: httpx.Response(200))
    out = engine.add_profile("alice", "user", "alice@example.com",
                             cookies={"sid": "secret-cookie"})
    assert out["has_cookies"] is True
    assert "secret-cookie" not in json.dumps(out)
    listed = db.list_auth_profiles(pid)
    assert listed[0]["name"] == "alice"
    assert "secret-cookie" not in json.dumps(listed)
    stored = db.get_auth_profile(pid, out["id"])
    assert stored["cookies_encrypted"]
    assert "secret-cookie" not in stored["cookies_encrypted"]
    db.close()


def test_horizontal_test_records_differential_evidence_and_matrix():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(db, pid)
    engine = _engine(db, pid, lambda request: httpx.Response(
        200, json={"owner": "a" if "sid=a" in request.headers.get("cookie", "")
                   else "b"}))
    engine.add_profile("a", "user", "a", cookies={"sid": "a"})
    engine.add_profile("b", "user", "b", cookies={"sid": "b"})
    out = asyncio.run(engine.run_tests(
        "horizontal", endpoint_ids=[endpoint_id], authorized=True))
    test = out["tests"][0]
    assert out["candidate"] == 1
    assert test["status"] == "candidate"
    assert test["evidence"]["diff"]["body_changed"] is True
    assert len(test["evidence"]["request_response"]) == 2
    assert test["evidence"]["substitutions"]
    matrix = db.list_permission_map(pid, endpoint_id=endpoint_id)
    assert {row["role"] for row in matrix} == {"user"}
    assert all(row["allowed"] for row in matrix)
    db.close()


def test_vertical_test_detects_low_denied_high_allowed():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(db, pid, path="https://example.com/api/admin")

    def handler(request: httpx.Request) -> httpx.Response:
        if "sid=low" in request.headers.get("cookie", ""):
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(200, json={"admin": True})

    engine = _engine(db, pid, handler)
    engine.add_profile("low", "user", "low", cookies={"sid": "low"})
    engine.add_profile("high", "admin", "high", cookies={"sid": "high"})
    out = asyncio.run(engine.run_tests(
        "vertical", endpoint_ids=[endpoint_id], authorized=True))
    test = out["tests"][0]
    assert test["status"] == "candidate"
    assert test["evidence"]["matrix"][0]["status"] == 403
    assert test["evidence"]["matrix"][1]["status"] == 200
    assert db.list_permission_map(pid, endpoint_id=endpoint_id)
    db.close()


def test_idor_uses_distinct_object_substitutions():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(
        db, pid, path="https://example.com/api/items/{id}",
        params=[{"name": "id", "location": "path", "required": True,
                 "type": "string"}])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": request.url.path.rsplit("/", 1)[-1]})

    engine = _engine(db, pid, handler)
    engine.add_profile("a", "user", "a", cookies={"sid": "a"})
    engine.add_profile("b", "user", "b", cookies={"sid": "b"})
    out = asyncio.run(engine.run_tests(
        "idor", endpoint_ids=[endpoint_id], authorized=True))
    test = out["tests"][0]
    assert test["status"] == "candidate"
    assert [row["object_id"] for row in test["evidence"]["substitutions"]] == [
        "1", "2"]
    assert test["evidence"]["diff"]["body_changed"] is True
    db.close()


def test_destructive_methods_are_blocked_without_sent_request():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(db, pid, method="POST",
                            path="https://example.com/api/items")
    engine = _engine(db, pid, lambda request: httpx.Response(200))
    engine.add_profile("a", "user", "a", cookies={"sid": "a"})
    engine.add_profile("b", "user", "b", cookies={"sid": "b"})
    out = asyncio.run(engine.run_tests(
        "horizontal", endpoint_ids=[endpoint_id], authorized=True))
    assert out["tests"][0]["status"] == "blocked"
    assert "destructive" in out["tests"][0]["evidence"]["reason"]
    assert db.list_permission_map(pid) == []
    db.close()


def test_permission_map_rebuilds_from_stored_tests():
    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(db, pid)
    engine = _engine(db, pid, lambda request: httpx.Response(200, text="ok"))
    engine.add_profile("a", "user", "a", cookies={"sid": "a"})
    engine.add_profile("b", "admin", "b", cookies={"sid": "b"})
    asyncio.run(engine.run_tests(
        "horizontal", endpoint_ids=[endpoint_id], authorized=True))
    db.clear_permission_map(pid)
    out = engine.rebuild_permission_map()
    assert out["rows"] >= 2
    assert out["map"]
    db.close()


def test_access_api_routes_expose_profiles_tests_and_map():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    endpoint_id = _endpoint(db, pid)
    auth = Auth(db)
    auth.create_user("access", "access@example.com", "Str0ng!Passw0rd",
                     role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "access")).scalar_one()
    status, body = API(db, auth).handle(
        "POST", "/api/access/profiles",
        {"X-API-Key": key},
        {"program_id": pid, "name": "a", "role": "user",
         "cookies": {"sid": "a"}})
    assert status == 200 and body["result"]["name"] == "a"
    status, body = API(db, auth).handle(
        "GET", f"/api/access/profiles?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["profiles"]
    status, body = API(db, auth).handle(
        "GET", f"/api/access/tests?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["tests"] == []
    status, body = API(db, auth).handle(
        "GET", f"/api/access/map?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["map"] == []
    db.close()