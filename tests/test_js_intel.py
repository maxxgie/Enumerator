import asyncio
import json
import os
import tempfile

import httpx

from scanner.core.db import Database, SCHEMA_VERSION
from scanner.platform.js_intel import (JsAnalyzer, entropy,
                                       extract_endpoints, extract_libraries,
                                       extract_secrets, parse_source_map,
                                       redact_text, source_map_url)


def _db():
    db = Database(tempfile.mkdtemp() + "/js.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _job_url(db, pid, url="https://example.com/app.js"):
    job_id = db.create_crawl_job(pid, "https://example.com/")
    url_id = db.record_crawl_url(job_id, url, status=200,
                                 content_type="application/javascript")
    return job_id, url_id


JS = """
const key = "AKIA1234567890ABCDEF";
const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijk";
const generic = "AbCdEf0123456789AbCdEf0123456789";
fetch("/api/users?debug=1");
axios.post("https://internal.example.com/v1/items", {x: 1});
xhr.open("DELETE", "/api/items/1");
const q = `query Users { users { id } }`;
const map = "app.js.map";
//# sourceMappingURL=app.js.map
"""


def test_schema_version_remains_18():
    assert SCHEMA_VERSION == "18"


def test_js_secret_patterns_redaction_and_entropy():
    rows = extract_secrets(JS, "https://example.com/app.js")
    kinds = {r["kind"] for r in rows}
    assert {"aws_key", "jwt", "generic_high_entropy"} & kinds
    assert all("AKIA1234567890ABCDEF" not in json.dumps(r) for r in rows)
    assert all("AbCdEf0123456789AbCdEf0123456789" not in json.dumps(r)
               for r in rows)
    assert all(r["redacted_preview"].endswith("***") for r in rows)
    assert all(0.0 <= r["entropy"] <= 8.0 for r in rows)
    assert "<redacted>" in redact_text("token=abcdef123456")


def test_js_endpoint_extraction_methods_and_params():
    rows = extract_endpoints(JS, "https://example.com/app.js")
    by_method = {(r["method"], r["url"]) for r in rows}
    assert ("GET", "https://example.com/api/users?debug=1") in by_method
    assert ("POST", "https://internal.example.com/v1/items") in by_method
    assert ("DELETE", "https://example.com/api/items/1") in by_method
    assert ("POST", "https://example.com/graphql") in by_method
    users = next(r for r in rows if r["url"].endswith("/api/users?debug=1"))
    assert "debug" in users["params"]
    assert users["line"] > 0


def test_js_library_and_source_map_parsing():
    libs = extract_libraries(
        "jQuery v3.6.0; bootstrap 5.2.3",
        headers={"x-powered-by": "Express/4.18.2"})
    names = {(r["name"], r["version"]) for r in libs}
    assert ("jquery", "3.6.0") in names
    assert ("bootstrap", "5.2.3") in names
    assert ("express", "4.18.2") in names
    parsed = parse_source_map(json.dumps({
        "version": 3,
        "sources": ["webpack://internal.example.com/src/a.js",
                    "src/b.js"],
        "sourcesContent": ["a", "b"],
        "names": ["x"],
    }))
    assert parsed["version"] == 3
    assert parsed["sources_content_count"] == 2
    assert "internal.example.com" in parsed["internal_hosts"]
    assert source_map_url(JS, {"source-map": "app.js.map"}) == "app.js.map"


def test_js_collect_job_integration_and_no_raw_secrets():
    db, pid = _db()
    job_id, url_id = _job_url(db, pid)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(".map"):
            return httpx.Response(200, text=json.dumps({
                "version": 3, "sources": ["webpack://internal.example.com/a.js"],
                "sourcesContent": ["secret"]}))
        return httpx.Response(200, text=JS,
                              headers={"x-powered-by": "Express/4.18.2"})

    engine = JsAnalyzer.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.collect_job(job_id))
    assert out["files"] == 1
    assert out["endpoints"] > 0
    assert out["secrets"] > 0
    assert out["libraries"] > 0
    files = db.list_js_files(pid)
    assert files and files[0]["url_id"] == url_id
    assert files[0]["source_map_url"] == "app.js.map"
    assert files[0]["source_map_data"]["sources_content_count"] == 1
    secrets = db.list_js_secrets(pid)
    assert secrets
    assert all("AKIA1234567890ABCDEF" not in json.dumps(s) for s in secrets)
    assert all(s["value_hash"] and s["redacted_preview"] for s in secrets)
    assert db.list_js_endpoints(pid)
    assert db.list_js_libraries(pid)
    db.close()


def test_js_scope_guard_blocks_out_of_scope_without_storage():
    db, pid = _db()
    job_id, _ = _job_url(db, pid, "https://evil.invalid/app.js")
    engine = JsAnalyzer.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text=JS)))
    out = asyncio.run(engine.collect_job(job_id))
    assert out["files"] == 0
    assert not db.list_js_files(pid)
    db.close()


def test_js_encrypted_blob_is_opt_in():
    db, pid = _db()
    job_id, _ = _job_url(db, pid)
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    engine = JsAnalyzer.for_program(
        db, pid, {"egress_guard": False, "js_encrypted_blob": True},
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text=JS)))
    asyncio.run(engine.collect_job(job_id))
    from scanner.core.crypto_store import decrypt_text
    files = db.list_js_files(pid)
    assert files
    with db.session() as s:
        from scanner.core.db import JsFile
        token = s.get(JsFile, files[0]["id"]).body_encrypted
    assert token
    assert "fetch" in decrypt_text(token)
    db.close()


def test_js_config_accepts_nested_settings():
    db, pid = _db()
    engine = JsAnalyzer.for_program(
        db, pid, {"settings": {"js_follow_source_maps": False,
                               "js_max_file_bytes": 4096}})
    assert engine.cfg["js_follow_source_maps"] is False
    assert engine.cfg["js_max_file_bytes"] == 4096
    db.close()


def test_js_clear_facts_removes_stale_rows():
    db, pid = _db()
    file_id = db.add_js_file(pid, "https://example.com/app.js", "sha", 1)
    db.record_js_endpoint(pid, file_id, "GET", "https://example.com/api/old")
    db.record_js_secret(pid, file_id, "aws_key", "hash", "AKIA***")
    db.record_js_library(pid, file_id, "jquery", "3.6.0")
    db.clear_js_file_facts(pid, file_id)
    assert not db.list_js_endpoints(pid)
    assert not db.list_js_secrets(pid)
    assert not db.list_js_libraries(pid)
    db.close()


def test_js_api_routes():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    job_id, _ = _job_url(db, pid)
    engine = JsAnalyzer.for_program(
        db, pid, {"egress_guard": False},
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text=JS)))
    asyncio.run(engine.collect_job(job_id))
    auth = Auth(db)
    auth.create_user("js", "js@example.com", "Str0ng!Passw0rd", role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "js")).scalar_one()
    status, body = API(db, auth).handle(
        "GET", f"/api/js/files?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["files"]
    status, body = API(db, auth).handle(
        "GET", f"/api/js/secrets?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["secrets"]
    assert all("AKIA1234567890ABCDEF" not in json.dumps(s)
               for s in body["secrets"])
    db.close()