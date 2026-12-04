import json
import tempfile

import jwt

from scanner.core.db import SCHEMA_VERSION, Database
from scanner.platform.vuln.auth_security import AuthSecurityEngine


def _db():
    db = Database(tempfile.mkdtemp() + "/auth-security.db")
    pid = db.create_program("p")
    db.add_scope_rule(pid, "allow", "domain", "example.com")
    return db, pid


def _engine(db, pid, **cfg):
    return AuthSecurityEngine.for_program(
        db, pid, {"auth_security": {"request_delay": 0, **cfg}})


def _flow(kind="login", url="https://example.com/login", steps=None):
    return {"kind": kind, "url": url, "steps": steps or []}


def test_schema_version_is_19():
    assert SCHEMA_VERSION == "32"


def test_jwt_none_alg_and_claims_redaction():
    db, pid = _db()
    token = jwt.encode({"sub": "alice", "password": "supersecret"}, None,
                       algorithm="none")
    out = _engine(db, pid).analyze_jwt(token)
    assert out["alg"] == "none"
    assert "jwt.alg_none" in out["issues"]
    assert out["claims"]["password"] == "<redacted>"
    assert token not in json.dumps(out)
    assert db.list_jwt_analysis()
    db.close()


def test_jwt_signature_verification_and_weak_secret_indicator():
    db, pid = _db()
    token = jwt.encode({"sub": "alice", "iss": "issuer", "aud": "app",
                        "exp": 9999999999}, "short", algorithm="HS256")
    out = _engine(db, pid).analyze_jwt(token, secret="short")
    assert out["signature_verified"] is True
    assert "jwt.weak_secret_indicator" in out["issues"]
    assert "jwt.exp_too_long" in out["issues"]
    db.close()


def test_session_cookie_flags_rotation_and_expiry():
    db, pid = _db()
    steps = [{
        "name": "login",
        "request": {"method": "POST", "url": "https://example.com/login",
                    "headers": {"Cookie": "sid=old"}, "body": ""},
        "response": {"status": 200,
                     "headers": {"Set-Cookie": "sid=old; Path=/"},
                     "body": "ok"},
    }]
    engine = _engine(db, pid)
    flow = engine.capture_flow("login", "https://example.com/login", steps)
    out = engine.analyze_flow(flow["id"])
    rules = {row["rule"] for row in out["observations"]}
    assert {"session.cookie_weak", "session.cookie_no_expiry",
            "session.rotation_missing"} <= rules
    assert "sid=old" not in json.dumps(out)
    db.close()


def test_account_enumeration_differential_response():
    db, pid = _db()
    steps = [
        {"name": "login",
         "request": {"method": "POST", "url": "https://example.com/login",
                     "body": "user=alice"},
         "response": {"status": 200, "body": "welcome"}},
        {"name": "login",
         "request": {"method": "POST", "url": "https://example.com/login",
                     "body": "user=missing"},
         "response": {"status": 401, "body": "no such user"}},
    ]
    engine = _engine(db, pid)
    flow = engine.capture_flow("login", "https://example.com/login", steps)
    out = engine.analyze_flow(flow["id"])
    assert any(row["rule"] == "enumeration.differential_response"
               for row in out["observations"])
    db.close()


def test_oauth_and_mfa_checks():
    db, pid = _db()
    steps = [
        {"name": "oauth",
         "request": {"method": "GET",
                     "url": "https://example.com/oauth/authorize?scope=admin",
                     "body": ""},
         "response": {"status": 302, "body": ""}},
        {"name": "login",
         "request": {"method": "POST", "url": "https://example.com/login",
                     "body": "user=alice"},
         "response": {"status": 200, "body": "ok"}},
    ]
    engine = _engine(db, pid)
    flow = engine.capture_flow("oauth", "https://example.com/oauth/authorize",
                               steps)
    out = engine.analyze_flow(flow["id"])
    rules = {row["rule"] for row in out["observations"]}
    assert {"oauth.redirect_uri_missing", "oauth.state_missing",
            "oauth.pkce_missing", "oauth.scope_overreach",
            "mfa.bypass_indicator"} <= rules
    db.close()


def test_auth_api_routes():
    from sqlalchemy import select

    from scanner.core.db import User
    from scanner.platform.api.api import API
    from scanner.platform.auth.auth import Auth

    db, pid = _db()
    auth = Auth(db)
    auth.create_user("authsec", "authsec@example.com", "Str0ng!Passw0rd",
                     role="admin")
    with db.session() as s:
        key = s.execute(select(User.api_key).where(
            User.username == "authsec")).scalar_one()
    api = API(db, auth)
    status, body = api.handle(
        "POST", "/api/auth/analyze", {"X-API-Key": key},
        {"program_id": pid, "flow": _flow()})
    assert status == 200
    assert body["result"]["flow_id"]
    status, body = api.handle(
        "GET", f"/api/auth/flows?program_id={pid}", {"X-API-Key": key}, None)
    assert status == 200 and body["flows"]
    db.close()