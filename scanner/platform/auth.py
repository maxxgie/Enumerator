"""Authentication & security — passlib bcrypt, JWT sessions, API keys, RBAC,
password policy, TOTP two-factor, account lockout, and password reset."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone

import jwt
from passlib.context import CryptContext

ROLES = {"admin": {"*"},
         "operator": {"scan:run", "scan:read", "report:read"},
         "viewer": {"scan:read", "report:read"}}

PASSWORD_MIN_LENGTH = 12
PASSWORD_UPPER = 1
PASSWORD_LOWER = 1
PASSWORD_DIGIT = 1
PASSWORD_SYMBOL = 1
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
PASSWORD_MAX_AGE_DAYS = 90

_pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(password: str) -> str:
    return _pwd.hash(password)


def verify_password(password: str, stored: str) -> bool:
    try:
        return _pwd.verify(password, stored)
    except Exception:  # noqa: BLE001
        return False


def new_api_key() -> str:
    return "sk_" + secrets.token_urlsafe(32)


def validate_password_policy(password: str) -> list[str]:
    """Return a list of policy violations (empty list means the password is valid)."""
    problems: list[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"must be at least {PASSWORD_MIN_LENGTH} characters")
    if sum(c.isupper() for c in password) < PASSWORD_UPPER:
        problems.append("must contain an uppercase letter")
    if sum(c.islower() for c in password) < PASSWORD_LOWER:
        problems.append("must contain a lowercase letter")
    if sum(c.isdigit() for c in password) < PASSWORD_DIGIT:
        problems.append("must contain a digit")
    symbols = sum((not c.isalnum()) for c in password)
    if symbols < PASSWORD_SYMBOL:
        problems.append("must contain a symbol")
    return problems


# ---------------------------------------------------------------- TOTP (RFC 6238)
def _totp_hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("utf-8")


def totp_now(secret_b32: str, at: int | None = None, step: int = 30, digits: int = 6) -> str:
    counter = int((at if at is not None else time.time()) // step)
    return _totp_hotp(secret_b32, counter, digits)


def verify_totp(secret_b32: str, code: str, at: int | None = None,
                step: int = 30, window: int = 1) -> bool:
    """Verify a TOTP code allowing +/- ``window`` steps of clock drift."""
    if not code or not code.isdigit():
        return False
    now = int(at if at is not None else time.time()) // step
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_hotp(secret_b32, now + delta), code):
            return True
    return False


def totp_uri(secret_b32: str, username: str, issuer: str = "TakeoverScanner") -> str:
    from urllib.parse import quote
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"


class Auth:
    def __init__(self, db, secret: str | None = None, max_sessions: int = 5):
        self.db = db
        self.secret = (secret or os.environ.get("SCANNER_JWT_SECRET")
                       or db.get_meta("jwt_secret"))
        if not self.secret:
            self.secret = secrets.token_urlsafe(32)
            db.set_meta("jwt_secret", self.secret)
        self.algorithm = "HS256"
        self.max_sessions = max_sessions

    def create_user(self, username: str, email: str, password: str, role: str = "viewer") -> int:
        if role not in ROLES:
            raise ValueError(f"role must be one of {sorted(ROLES)}")
        problems = validate_password_policy(password)
        if problems:
            raise ValueError("password policy: " + "; ".join(problems))
        return self.db.add_user(username, email, role, new_api_key(),
                                password_hash=hash_password(password))

    def get_user(self, username: str):
        from sqlalchemy import select
        from ..core.db import User
        with self.db.session() as s:
            return s.execute(select(User).where(
                User.username == username)).scalar_one_or_none()

    def provision_user(self, username: str, email: str, role: str = "viewer") -> int:
        """Create a user from an SSO identity with an unguessable random password.

        Bypasses the interactive password policy because the credential is
        managed by the identity provider, not the user.
        """
        if role not in ROLES:
            raise ValueError(f"role must be one of {sorted(ROLES)}")
        if self.get_user(username) is not None:
            raise ValueError(f"user already exists: {username}")
        alphabet = (secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ")
                    + secrets.choice("abcdefghijkmnopqrstuvwxyz")
                    + secrets.choice("23456789")
                    + secrets.choice("!@#$%^&*"))
        body = "".join(secrets.choice(
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*")
            for _ in range(28))
        return self.db.add_user(username, email, role, new_api_key(),
                                password_hash=hash_password(alphabet + body))

    def authenticate_key(self, api_key: str):
        from sqlalchemy import select
        from ..core.db import ApiKeyMeta
        if not api_key:
            return None
        prefix = api_key[:12]
        with self.db.session() as s:
            meta = s.execute(select(ApiKeyMeta).where(
                ApiKeyMeta.key_prefix == prefix)).scalar_one_or_none()
            if meta:
                if meta.revoked:
                    return None
                if meta.expires_at and meta.expires_at < _now():
                    return None
        return self.db.user_by_key(api_key)

    # ---- API key lifecycle (expiry / rotation / scopes) ----
    def create_api_key(self, username: str, scopes: list[str] | None = None,
                       expires_at: str | None = None) -> str:
        from sqlalchemy import select
        from ..core.db import User
        key = new_api_key()
        with self.db.session() as s:
            user = s.execute(select(User).where(
                User.username == username)).scalar_one_or_none()
            if not user:
                raise ValueError("user not found")
            user.api_key = hashlib.sha256(key.encode()).hexdigest()
            s.commit()
        self.db.set_api_key_meta(key[:12], scopes or ["*"], expires_at)
        return key

    def rotate_api_key(self, username: str, scopes: list[str] | None = None,
                       expires_at: str | None = None) -> str:
        from sqlalchemy import select
        from ..core.db import User
        with self.db.session() as s:
            user = s.execute(select(User).where(
                User.username == username)).scalar_one_or_none()
            old = user.api_key if user else None
        if old:
            self.db.revoke_api_key(old[:12])
        key = self.create_api_key(username, scopes, expires_at)
        self.db.set_api_key_meta(key[:12], scopes or ["*"], expires_at,
                                 rotated_from=old[:12] if old else None)
        return key

    def key_scopes(self, api_key: str) -> list[str]:
        meta = self.db.api_key_meta(api_key[:12]) if api_key else None
        return meta["scopes"] if meta else []

    # ---- account lockout + 2FA-aware login ----
    def login(self, username: str, password: str, totp_code: str | None = None,
              ip: str = "", user_agent: str = "") -> str | None:
        from sqlalchemy import select
        from ..core.db import User
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user or not user.password_hash:
                self.db.record_login(username, ip, user_agent, False, "no_user")
                return None
            if user.locked_until and user.locked_until > _now():
                self.db.record_login(username, ip, user_agent, False, "locked")
                return None
            if self.password_expired(user):
                self.db.record_login(username, ip, user_agent, False, "expired")
                return None
            if not verify_password(password, user.password_hash):
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    user.locked_until = _lock_until()
                    user.failed_attempts = 0
                s.commit()
                self.db.record_login(username, ip, user_agent, False, "bad_password")
                return None
            if user.totp_secret and not verify_totp(user.totp_secret, totp_code or ""):
                user.failed_attempts += 1
                s.commit()
                self.db.record_login(username, ip, user_agent, False, "bad_totp")
                return None
            user.failed_attempts = 0
            user.locked_until = None
            s.commit()
            self.db.record_login(username, ip, user_agent, True, "ok")
            payload = {"sub": username, "role": user.role,
                       "jti": secrets.token_urlsafe(8),
                       "exp": datetime.now(timezone.utc) + timedelta(hours=12)}
            token = jwt.encode(payload, self.secret, algorithm=self.algorithm)
            self._create_session(user.id, token)
            return token

    def login_history(self, username: str | None = None, limit: int = 100):
        return self.db.login_history(username, limit)

    def security_events(self, username: str | None = None, limit: int = 100):
        """Security-relevant events (failed logins, lockouts, anomalies)."""
        hist = self.db.login_history(username, limit)
        return [h for h in hist if (not h["ok"]) or h["reason"] == "anomaly"]

    def detect_anomaly(self, username: str, ip: str, user_agent: str) -> bool:
        """True if this (ip, user_agent) is new for the user (session anomaly)."""
        for h in self.db.login_history(username, limit=50):
            if h["ip"] == ip and h["user_agent"] == user_agent:
                return False
        return True

    def decode_token(self, token: str) -> dict | None:
        try:
            return jwt.decode(token, self.secret, algorithms=[self.algorithm])
        except Exception:  # noqa: BLE001
            return None

    # ---- TOTP 2FA enrolment ----
    def enroll_totp(self, username: str) -> dict:
        from sqlalchemy import select
        from ..core.db import User
        secret = generate_totp_secret()
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user:
                raise ValueError("user not found")
            user.totp_secret = secret
            s.commit()
        return {"secret": secret, "uri": totp_uri(secret, username)}

    def disable_totp(self, username: str) -> None:
        from sqlalchemy import select
        from ..core.db import User
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if user:
                user.totp_secret = None
                s.commit()

    # ---- session management ----
    def _create_session(self, user_id: int, token: str, hours: int = 12) -> None:
        from sqlalchemy import select
        from ..core.db import AuthSession
        with self.db.session() as s:
            # Concurrent session control: revoke oldest beyond max_sessions.
            active = s.execute(select(AuthSession).where(
                AuthSession.user_id == user_id,
                AuthSession.revoked.is_(False))).scalars().all()
            if len(active) >= self.max_sessions:
                for old in active[: len(active) - self.max_sessions + 1]:
                    old.revoked = True
            s.add(AuthSession(user_id=user_id, token=token,
                              created_at=_now(),
                              expires_at=_from_now(hours), revoked=False))
            s.commit()

    def revoke_all_sessions(self, username: str) -> int:
        from sqlalchemy import select
        from ..core.db import AuthSession, User
        with self.db.session() as s:
            user = s.execute(select(User).where(
                User.username == username)).scalar_one_or_none()
            if not user:
                return 0
            rows = s.execute(select(AuthSession).where(
                AuthSession.user_id == user.id,
                AuthSession.revoked.is_(False))).scalars().all()
            for r in rows:
                r.revoked = True
            s.commit()
            return len(rows)

    def revoke_session(self, token: str) -> None:
        from sqlalchemy import select
        from ..core.db import AuthSession
        with self.db.session() as s:
            sess = s.execute(select(AuthSession).where(AuthSession.token == token)).scalar_one_or_none()
            if sess:
                sess.revoked = True
                s.commit()

    def list_sessions(self, username: str) -> list[dict]:
        from sqlalchemy import select
        from ..core.db import AuthSession, User
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user:
                return []
            rows = s.execute(select(AuthSession).where(
                AuthSession.user_id == user.id, AuthSession.revoked.is_(False))).scalars().all()
            return [{"token": r.token[:16] + "...", "created_at": r.created_at,
                     "expires_at": r.expires_at} for r in rows]

    def session_valid(self, token: str) -> bool:
        from sqlalchemy import select
        from ..core.db import AuthSession
        with self.db.session() as s:
            sess = s.execute(select(AuthSession).where(AuthSession.token == token)).scalar_one_or_none()
            if not sess or sess.revoked or sess.expires_at <= _now():
                return False
            return self.decode_token(token) is not None

    # ---- password reset workflow ----
    def request_reset(self, username: str) -> str:
        """Create a single-use reset token (raw token returned to caller/CLI)."""
        from sqlalchemy import select
        from ..core.db import PasswordReset, User
        raw = secrets.token_urlsafe(32)
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user:
                raise ValueError("user not found")
            s.add(PasswordReset(user_id=user.id, token_hash=hashlib.sha256(
                raw.encode()).hexdigest(), created_at=_now(),
                expires_at=_from_now(1), used=False))
            s.commit()
        return raw

    def reset_password(self, username: str, raw_token: str, new_password: str) -> None:
        from sqlalchemy import select
        from ..core.db import PasswordReset, User
        problems = validate_password_policy(new_password)
        if problems:
            raise ValueError("password policy: " + "; ".join(problems))
        digest = hashlib.sha256(raw_token.encode()).hexdigest()
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user:
                raise ValueError("user not found")
            pr = s.execute(select(PasswordReset).where(
                PasswordReset.user_id == user.id, PasswordReset.token_hash == digest,
                PasswordReset.used.is_(False))).scalar_one_or_none()
            if not pr or pr.expires_at <= _now():
                raise ValueError("invalid or expired reset token")
            user.password_hash = hash_password(new_password)
            user.failed_attempts = 0
            user.locked_until = None
            user.password_changed_at = _now()
            pr.used = True
            s.commit()

    def password_expired(self, user) -> bool:
        if not user.password_changed_at:
            return False
        try:
            changed = datetime.fromisoformat(user.password_changed_at)
        except Exception:  # noqa: BLE001
            return False
        age = datetime.now(timezone.utc) - changed
        return age.days >= PASSWORD_MAX_AGE_DAYS

    # ---- custom roles & permission editor (fine-grained RBAC) ----
    def create_role(self, name: str, permissions: list[str]) -> int:
        import json
        from sqlalchemy import select
        from ..core.db import Role
        with self.db.session() as s:
            existing = s.execute(select(Role).where(Role.name == name)).scalar_one_or_none()
            if existing:
                existing.permissions = json.dumps(permissions)
                s.commit()
                return existing.id
            r = Role(name=name, permissions=json.dumps(permissions), created_at=_now())
            s.add(r)
            s.commit()
            return r.id

    def set_role_permissions(self, name: str, permissions: list[str]) -> None:
        self.create_role(name, permissions)

    def _db_permissions(self, role: str) -> set[str]:
        import json
        from sqlalchemy import select
        from ..core.db import Role
        with self.db.session() as s:
            r = s.execute(select(Role).where(Role.name == role)).scalar_one_or_none()
            if r:
                try:
                    return set(json.loads(r.permissions))
                except Exception:  # noqa: BLE001
                    return set()
        return set()

    def has_permission(self, role: str, permission: str) -> bool:
        grants = set(ROLES.get(role, set()))
        grants |= self._db_permissions(role)
        return "*" in grants or permission in grants

    def require(self, role: str, permission: str) -> None:
        if not self.has_permission(role, permission):
            raise PermissionError(f"role {role!r} lacks permission {permission!r}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _from_now(hours: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()


def _lock_until() -> str:
    return _from_now(LOCKOUT_MINUTES / 60.0)