"""Authentication & security — passlib bcrypt, JWT sessions, API keys, RBAC,
password policy, TOTP two-factor, account lockout, and password reset."""

from __future__ import annotations

import base64
import hashlib
import hmac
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
    def __init__(self, db, secret: str | None = None):
        self.db = db
        self.secret = secret or secrets.token_urlsafe(32)
        self.algorithm = "HS256"

    def create_user(self, username: str, email: str, password: str, role: str = "viewer") -> int:
        if role not in ROLES:
            raise ValueError(f"role must be one of {sorted(ROLES)}")
        problems = validate_password_policy(password)
        if problems:
            raise ValueError("password policy: " + "; ".join(problems))
        return self.db.add_user(username, email, role, new_api_key(),
                                password_hash=hash_password(password))

    def authenticate_key(self, api_key: str):
        return self.db.user_by_key(api_key)

    # ---- account lockout + 2FA-aware login ----
    def login(self, username: str, password: str, totp_code: str | None = None) -> str | None:
        from sqlalchemy import select
        from .db import User
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if not user or not user.password_hash:
                return None
            if user.locked_until and user.locked_until > _now():
                return None
            if not verify_password(password, user.password_hash):
                user.failed_attempts += 1
                if user.failed_attempts >= MAX_FAILED_ATTEMPTS:
                    user.locked_until = _lock_until()
                    user.failed_attempts = 0
                s.commit()
                return None
            if user.totp_secret and not verify_totp(user.totp_secret, totp_code or ""):
                user.failed_attempts += 1
                s.commit()
                return None
            user.failed_attempts = 0
            user.locked_until = None
            s.commit()
            payload = {"sub": username, "role": user.role,
                       "exp": datetime.now(timezone.utc) + timedelta(hours=12)}
            token = jwt.encode(payload, self.secret, algorithm=self.algorithm)
            self._create_session(user.id, token)
            return token

    def decode_token(self, token: str) -> dict | None:
        try:
            return jwt.decode(token, self.secret, algorithms=[self.algorithm])
        except Exception:  # noqa: BLE001
            return None

    # ---- TOTP 2FA enrolment ----
    def enroll_totp(self, username: str) -> dict:
        from sqlalchemy import select
        from .db import User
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
        from .db import User
        with self.db.session() as s:
            user = s.execute(select(User).where(User.username == username)).scalar_one_or_none()
            if user:
                user.totp_secret = None
                s.commit()

    # ---- session management ----
    def _create_session(self, user_id: int, token: str, hours: int = 12) -> None:
        from .db import AuthSession
        with self.db.session() as s:
            s.add(AuthSession(user_id=user_id, token=token,
                              created_at=_now(),
                              expires_at=_from_now(hours), revoked=False))
            s.commit()

    def revoke_session(self, token: str) -> None:
        from sqlalchemy import select
        from .db import AuthSession
        with self.db.session() as s:
            sess = s.execute(select(AuthSession).where(AuthSession.token == token)).scalar_one_or_none()
            if sess:
                sess.revoked = True
                s.commit()

    def list_sessions(self, username: str) -> list[dict]:
        from sqlalchemy import select
        from .db import AuthSession, User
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
        from .db import AuthSession
        with self.db.session() as s:
            sess = s.execute(select(AuthSession).where(AuthSession.token == token)).scalar_one_or_none()
            if not sess or sess.revoked or sess.expires_at <= _now():
                return False
            return self.decode_token(token) is not None

    # ---- password reset workflow ----
    def request_reset(self, username: str) -> str:
        """Create a single-use reset token (raw token returned to caller/CLI)."""
        from sqlalchemy import select
        from .db import PasswordReset, User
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
        from .db import PasswordReset, User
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
            pr.used = True
            s.commit()

    def has_permission(self, role: str, permission: str) -> bool:
        grants = ROLES.get(role, set())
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