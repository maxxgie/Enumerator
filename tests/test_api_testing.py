import asyncio
import json
import os
import tempfile

import httpx

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.api_testing import (
    ApiTestingEngine,
    detect_format,
    graphql_query_metrics,
    parse_graphql_schema,
    parse_openapi,
    parse_postman,
)


def _db():
    db = Database(tempfile.mkdtemp() + "/api.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _endpoint(db, pid, method="GET", path="https://example.com/api/items/1",
              params=None, source="crawl"):
    return db.add_api_endpoint(pid, method, path, params=params or [],
                               source=source)


OPENAPI = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://example.com"}],
    "components": {"securitySchemes": {
        "bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/users/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True,
                            "schema": {"type": "string"}}],
            "get": {
                "security": [{"bearer": []}],
                "responses": {"200": {
                    "description": "ok",
                    "content": {"application/json": {}}}},
            },
        }
    },
}


def test_schema_version_remains_18():
    assert SCHEMA_VERSION == "35"


def test_openapi_parser_maps_methods_params_auth_and_responses():
    rows = parse_openapi(OPENAPI, "openapi.json")
    assert len(rows) == 1
    row = rows[0]
    assert row["method"] == "GET"
    assert row["path"] == "https://example.com/users/{id}"
    assert row["auth_type"] == "bearer"
    assert any(p["name"] == "id" and p["location"] == "path"
               for p in row["params"])
    assert row["responses"][0]["code"] == "200"
    assert row["spec_excerpt"]


def test_postman_parser_and_format_detection():
    postman = {"item": [{
        "name": "list",
        "request": {"method": "GET",
                    "url": {"raw": "https://example.com/api/items?limit=1",
                            "query": [{"key": "limit"}]}},
        "response": [{"code": 200, "name": "ok"}],
    }]}
    assert detect_format("collection.json", json.dumps(postman)) == "postman"
    rows = parse_postman(postman, "collection.json")
    assert rows[0]["method"] == "GET"
    assert rows[0]["params"][0]["name"] == "limit"
    assert rows[0]["responses"][0]["code"] == "200"


def test_graphql_parser_and_query_metrics():
    sdl = """
    type Query { users: [User!]! user(id: ID!): User }
    type User { id: ID! email: String }
    """
    parsed = parse_graphql_schema(sdl)
    assert parsed["schema_hash"]
    assert "Query" in parsed["types"]
    assert "User" in parsed["types"]
    assert {"users", "user"} <= set(parsed["queries"])
    metrics = graphql_query_metrics("query { a { b { c } } }")
    assert metrics["depth"] == 3
    assert metrics["fields"] == 3
    assert metrics["complexity"] == 9


def test_import_spec_persists_endpoints_and_spec():
    db, pid = _db()
    path = tempfile.mkdtemp() + "/openapi.json"
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(OPENAPI, handle)
    engine = ApiTestingEngine.for_program(db, pid, {"egress_guard": False})
    out = engine.import_spec(path)
    assert out["format"] == "openapi"
    assert out["endpoints"] == 1
    specs = db.list_api_specs(pid)
    endpoints = db.list_api_endpoints(pid)
    assert specs and specs[0]["format"] == "openapi"
    assert endpoints and endpoints[0]["spec_id"] == specs[0]["id"]
    assert endpoints[0]["auth_type"] == "bearer"
    db.close()


def test_idor_diff_detects_cross_identity_data_change():
    db, pid = _db()
    endpoint_id = _endpoint(db, pid, params=[
        {"name": "id", "location": "path", "required": True, "type": "string"}])
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    from scanner.core.crypto_store import encrypt_text
    db.put_crawl_session(pid, "a", encrypt_text(json.dumps({"sid": "a"})))
    db.put_crawl_session(pid, "b", encrypt_text(json.dumps({"sid": "b"})))

    def handler(request: httpx.Request) -> httpx.Response:
        owner = "a" if "sid=a" in request.headers.get("cookie", "") else "b"
        return httpx.Response(200, json={"id": 1, "owner": owner})

    engine = ApiTestingEngine.for_program(
        db, pid, {"egress_guard": False, "api": {"request_delay": 0}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.run_tests(
        "idor", endpoint_ids=[endpoint_id], authorized=True,
        identities=["a", "b"]))
    assert out["candidate"] == 1
    test = out["tests"][0]
    assert test["status"] == "candidate"
    assert test["evidence"]["diff"]["body_changed"] is True
    assert [row["object_id"] for row in test["evidence"]["substitutions"]] == [
        "1", "2"]
    assert "sid=a" not in json.dumps(test["evidence"])
    assert db.list_api_tests(pid, endpoint_id=endpoint_id)
    db.close()


def test_ratelimit_parser_stops_on_429_and_records_headers():
    db, pid = _db()
    endpoint_id = _endpoint(db, pid, path="https://example.com/api/items")
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 2:
            return httpx.Response(429, headers={"retry-after": "1"})
        return httpx.Response(200, text="ok")

    engine = ApiTestingEngine.for_program(
        db, pid, {"egress_guard": False,
                  "api": {"max_requests": 5, "request_delay": 0}},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.run_tests(
        "ratelimit", endpoint_ids=[endpoint_id], authorized=True))
    test = out["tests"][0]
    assert test["status"] == "candidate"
    assert test["evidence"]["statuses"] == [200, 429]
    assert test["evidence"]["stopped_on_429"] is True
    assert test["evidence"]["limit_headers"]["retry-after"] == "1"
    db.close()


def test_sensitive_and_massassign_checks_are_evidence_producing():
    db, pid = _db()
    sensitive_id = _endpoint(db, pid, path="https://example.com/api/me")
    mass_id = _endpoint(
        db, pid, method="POST", path="https://example.com/api/me",
        params=[{"name": "role", "location": "body", "required": False,
                 "type": "string"},
                {"name": "role", "location": "body", "required": False,
                 "type": "string"}])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"email": "a@example.com",
                                         "password": "supersecretvalue"})

    engine = ApiTestingEngine.for_program(
        db, pid, {"egress_guard": False,
                  "api": {"request_delay": 0, "allow_destructive": True}},
        transport=httpx.MockTransport(handler))
    sensitive = asyncio.run(engine.run_tests(
        "sensitive", endpoint_ids=[sensitive_id], authorized=True))["tests"][0]
    assert sensitive["status"] == "candidate"
    assert {row["classification"] for row in sensitive["evidence"]["fields"]} == {
        "pii", "secret"}
    assert "supersecretvalue" not in json.dumps(sensitive["evidence"]["fields"])
    mass = asyncio.run(engine.run_tests(
        "massassign", endpoint_ids=[mass_id], authorized=True))["tests"][0]
    assert mass["status"] == "candidate"
    assert mass["evidence"]["duplicate_params"] == ["role"]
    assert "role" in mass["evidence"]["privileged_params"]
    db.close()


def test_destructive_methods_are_blocked_by_default():
    db, pid = _db()
    endpoint_id = _endpoint(db, pid, method="POST",
                            path="https://example.com/api/items")
    engine = ApiTestingEngine.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(lambda request: httpx.Response(200)))
    out = asyncio.run(engine.run_tests(
        "sensitive", endpoint_ids=[endpoint_id], authorized=True))
    assert out["tests"][0]["status"] == "blocked"
    assert "destructive" in out["tests"][0]["evidence"]["reason"]
    db.close()


def test_graphql_introspection_updates_schema_and_complexity():
    db, pid = _db()
    endpoint_id = _endpoint(db, pid, method="POST",
                            path="https://example.com/graphql")
    introspection = {"data": {"__schema": {"queryType": {"name": "Query"},
        "types": [{"kind": "OBJECT", "name": "Query",
                   "fields": [{"name": "users"}]},
                  {"kind": "OBJECT", "name": "User",
                   "fields": [{"name": "email"}]}]}}}

    engine = ApiTestingEngine.for_program(
        db, pid, {"egress_guard": False,
                  "api": {"graphql_introspection": True, "request_delay": 0}},
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json=introspection)))
    out = asyncio.run(engine.run_tests(
        "graphql", endpoint_ids=[endpoint_id], authorized=True))
    test = out["tests"][0]
    assert test["evidence"]["introspection_enabled"] is True
    assert "User" in test["evidence"]["types"]
    assert "users" in test["evidence"]["queries"]
    assert db.list_api_graphql(pid)
    db.close()


def test_api_routes_expose_specs_endpoints_and_tests():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    endpoint_id = _endpoint(db, pid)
    db.record_api_test(pid, endpoint_id, "sensitive", "negative", {"ok": True})
    auth = Auth(db)
    auth.create_user("api", "api@example.com", "Str0ng!Passw0rd", role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "api")).scalar_one()
    status, body = API(db, auth).handle(
        "GET", f"/api/api/endpoints?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["endpoints"]
    status, body = API(db, auth).handle(
        "GET", f"/api/api/tests?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["tests"]
    status, body = API(db, auth).handle(
        "GET", f"/api/api/specs?program_id={pid}",
        {"X-API-Key": key}, None)
    assert status == 200 and body["specs"] == []
    db.close()