import asyncio
import os
import tempfile

import httpx

from scanner.core.db import CrawlUrl, Database, SCHEMA_VERSION
from scanner.platform.http_intel import (HttpAnalysisEngine, evaluate_rules,
                                         redact_headers, redact_url)


def _db():
    db = Database(tempfile.mkdtemp() + "/http.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _job_url(db, pid, url="https://example.com/login?debug=1"):
    job_id = db.create_crawl_job(pid, url)
    url_id = db.record_crawl_url(job_id, url, status=200,
                                 response_headers={"server": "nginx/1.2"})
    return job_id, url_id


GOOD_HEADERS = {
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
    "cache-control": "no-store",
    "set-cookie": "sid=abc; Secure; HttpOnly; SameSite=Strict",
}


def test_schema_version_remains_18():
    assert SCHEMA_VERSION == "20"


def test_http_rules_positive_and_negative():
    bad = evaluate_rules(
        "https://example.com/login?debug=1", 200,
        {"content-security-policy": "default-src *",
         "set-cookie": "sid=abc; Path=/",
         "server": "nginx/1.2"},
        body="Traceback (most recent call last): boom",
        request_headers={"origin": "https://recon.invalid"})
    ids = {item["rule_id"] for item in bad}
    assert {"hsts.missing", "xfo.missing",
            "referrer.missing", "permissions.missing", "cookie.secure",
            "cookie.httponly", "cookie.samesite", "cache.sensitive",
            "error.stack-trace", "error.version-banner"} <= ids
    assert "csp.weak" in ids

    good = evaluate_rules("https://example.com/", 200, GOOD_HEADERS,
                          body="safe", request_headers={})
    good_ids = {item["rule_id"] for item in good}
    assert not good_ids


def test_http_cors_and_redirect_rules():
    cors = evaluate_rules(
        "https://example.com/", 200,
        {"access-control-allow-origin": "*"}, request_headers={})
    assert "cors.wildcard" in {i["rule_id"] for i in cors}

    reflected = evaluate_rules(
        "https://example.com/", 200,
        {"access-control-allow-origin": "https://recon.invalid",
         "access-control-allow-credentials": "true"},
        request_headers={"origin": "https://recon.invalid"})
    assert "cors.credential-reflection" in {i["rule_id"] for i in reflected}

    missing_origin = evaluate_rules(
        "https://example.com/", 200,
        {"access-control-allow-origin": "https://recon.invalid",
         "access-control-allow-credentials": "true"},
        request_headers={})
    assert "cors.credential-reflection" not in {
        i["rule_id"] for i in missing_origin}

    redirect = evaluate_rules(
        "https://example.com/", 302, {},
        redirect_chain=["https://example.com/", "https://evil.org/"],
        final_url="https://evil.org/")
    assert "redirect.external" in {i["rule_id"] for i in redirect}


def test_http_weak_variants_and_auth_redirect():
    weak = evaluate_rules(
        "https://example.com/api?debug=1", 200,
        {"content-security-policy": "default-src 'unsafe-inline'",
         "strict-transport-security": "max-age=100",
         "x-frame-options": "ALLOW-FROM https://example.com",
         "referrer-policy": "unsafe-url",
         "set-cookie": "sid=abc; HttpOnly; SameSite=None",
         "cache-control": "public, max-age=60",
         "server": "Apache/2.4.1"},
        body="Fatal error: boom")
    ids = {item["rule_id"] for item in weak}
    assert {"csp.weak", "hsts.weak", "xfo.weak", "referrer.weak",
            "cookie.samesite-none", "cache.sensitive", "error.framework",
            "error.debug-param"} <= ids

    auth = evaluate_rules(
        "https://example.com/", 302, {},
        redirect_chain=["https://example.com/"],
        final_url="https://example.com/login")
    assert "redirect.auth" in {item["rule_id"] for item in auth}


def test_http_redaction():
    red = redact_headers({"Authorization": "Bearer secret",
                          "Set-Cookie": "sid=secret"})
    assert red["authorization"].startswith("sha256:")
    assert "secret" not in red["authorization"]
    assert red["set-cookie"].startswith("sha256:")
    assert "secret" not in red["set-cookie"]
    assert "<redacted>" in redact_url("https://example.com/x?token=abc")


def test_http_diff_records_changes():
    db, pid = _db()
    job_id, url_id = _job_url(db, pid, "https://example.com/")
    engine = HttpAnalysisEngine.for_program(db, pid, {"egress_guard": False})
    baseline_id = engine.baseline(url_id)
    with db.session() as s:
        row = s.get(CrawlUrl, url_id)
        row.status = 500
        row.body_sha256 = "changed"
        row.body_size = 99
        s.commit()
    out = engine.diff(baseline_id, job_id=job_id)
    assert "status" in out["changed_fields"]
    assert "body_hash" in out["changed_fields"]
    assert db.list_http_diffs(pid, baseline_id)


def test_http_analyze_job_integration():
    db, pid = _db()
    job_id, url_id = _job_url(db, pid)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="Traceback (most recent call last)",
                              headers={"server": "nginx/1.2"})

    engine = HttpAnalysisEngine.for_program(
        db, pid, {"egress_guard": False}, transport=httpx.MockTransport(handler))
    out = asyncio.run(engine.analyze_job(job_id))
    assert out["urls"] == 1
    assert out["observations"] > 0
    assert out["baselines"] == 1
    rows = db.list_http_observations(pid, url_id=url_id)
    assert rows
    assert all("secret" not in str(r["evidence"]) for r in rows)


def test_http_full_capture_is_opt_in_encrypted():
    from scanner.core.crypto_store import decrypt_text
    db, pid = _db()
    job_id, url_id = _job_url(db, pid, "https://example.com/")
    os.environ["SCANNER_ENCRYPTION_KEY"] = "test-key"
    engine = HttpAnalysisEngine.for_program(
        db, pid,
        {"egress_guard": False, "http_full_capture": True},
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, text="ok")))
    asyncio.run(engine.analyze_job(job_id))
    rows = db.list_http_observations(pid, url_id=url_id)
    assert rows
    token = rows[0]["evidence"].get("full_capture_encrypted")
    assert token
    assert "ok" in decrypt_text(token)
    db.close()


def test_http_api_route():
    from sqlalchemy import select
    from scanner.core.db import User
    from scanner.platform.api import API
    from scanner.platform.auth import Auth

    db, pid = _db()
    job_id, url_id = _job_url(db, pid)
    db.record_http_observation(pid, url_id, "header", "x-test", "v", "low",
                               "test.rule", {"ok": True})
    auth = Auth(db)
    auth.create_user("http", "http@example.com", "Str0ng!Passw0rd",
                     role="viewer")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "http")).scalar_one()
    status, body = API(db, auth).handle(
        "GET", f"/api/http/observations?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200
    assert body["observations"]
    db.close()