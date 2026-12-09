"""Unified identity layer for authenticated scanning.

Enumerator historically grew *two* parallel auth stores:

* ``auth_profiles`` (legacy) — encrypted cookie/storage blobs, used by the
  access-control engine and the crawler, but with no login capability.
* ``scan_auth_profiles`` + ``session_states`` (robust) — login-capable
  profiles (form/header/bearer/cookie/oauth) with refresh, managed by
  :class:`SessionManager`, but invisible to the access-control engine.

:class:`IdentityPool` merges both stores into one list of :class:`Identity`
records so every engine (security checks, access testing, CSRF, business
logic, browser crawl) sees the same identities with cookies, headers and
tokens resolved. Robust identities can be (re-)logged-in on demand via
:class:`SessionManager`; legacy identities are used as stored.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx


def totp(secret_b32: str, at: float | None = None, digits: int = 6,
         period: int = 30) -> str:
    """RFC 6238 TOTP code for a base32 secret (used for MFA-configured profiles)."""
    secret = secret_b32.strip().upper().replace(" ", "")
    secret += "=" * (-len(secret) % 8)
    key = base64.b32decode(secret)
    counter = int((at or time.time()) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


@dataclass
class Identity:
    """One authorized test identity (user) resolved from either auth store."""

    name: str
    role: str = "user"
    user_ref: str = ""
    source: str = "legacy"          # legacy | robust
    profile_id: int | None = None   # robust (scan_auth_profiles) id
    legacy_id: int | None = None    # auth_profiles id
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    auth_type: str = ""
    scopes: list[str] = field(default_factory=list)
    storage_state: dict | None = None
    metadata: dict = field(default_factory=dict)

    @property
    def has_auth(self) -> bool:
        return bool(self.cookies or self.headers or self.tokens)

    def auth_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = dict(self.headers)
        if "access_token" in self.tokens:
            headers.setdefault("Authorization", f"Bearer {self.tokens['access_token']}")
        if extra:
            headers.update(extra)
        return headers

    def apply_to_client(self, client: httpx.AsyncClient) -> None:
        """Apply this identity's cookies/headers to an existing client."""
        try:
            client.cookies.clear()
        except Exception:
            pass
        for name, value in self.cookies.items():
            client.cookies.set(name, value)
        for name, value in self.auth_headers().items():
            client.headers[name] = value

    def to_legacy_profile(self) -> dict:
        """Shape expected by AccessTestingEngine._load_profile/_request."""
        return {"name": self.name, "role": self.role, "user_ref": self.user_ref,
                "id": self.legacy_id or self.profile_id,
                "cookies": dict(self.cookies), "headers": dict(self.auth_headers()),
                "tokens": dict(self.tokens)}

    def storage_state_for_browser(self) -> dict | None:
        """Playwright ``storage_state`` mapping for this identity, if any."""
        if self.storage_state:
            return self.storage_state
        if not self.cookies:
            return None
        now = datetime.now(UTC).timestamp()
        return {"cookies": [{"name": k, "value": v, "domain": "", "path": "/",
                              "expires": now + 3600, "httpOnly": True,
                              "secure": True, "sameSite": "Lax"}
                             for k, v in self.cookies.items()],
                "origins": []}


def _decrypt_json(text: str) -> Any:
    if not text:
        return {}
    try:
        from cryptography.fernet import Fernet

        from ...core.crypto_store import load_key

        return json.loads(Fernet(load_key()).decrypt(text.encode()).decode())
    except Exception:
        return {}


class IdentityPool:
    """Merged view over the legacy and robust auth stores for one program."""

    def __init__(self, db, program_id: int):
        self.db = db
        self.program_id = program_id
        self._cache: list[Identity] | None = None

    def _legacy_identities(self) -> list[Identity]:
        out: list[Identity] = []
        try:
            rows = self.db.list_auth_profiles(self.program_id, limit=200)
        except Exception:
            rows = []
        for row in rows:
            full = self.db.get_auth_profile(self.program_id, int(row["id"])) or row
            cookies = _decrypt_json(full.get("cookies_encrypted", ""))
            state = _decrypt_json(full.get("storage_state_encrypted", ""))
            headers: dict[str, str] = {}
            tokens: dict[str, str] = {}
            if isinstance(state, dict):
                headers.update({str(k): str(v) for k, v in
                                (state.get("headers") or {}).items()})
                tokens.update({str(k): str(v) for k, v in
                               (state.get("tokens") or {}).items()})
                if not cookies and isinstance(state.get("cookies"), dict):
                    cookies = state["cookies"]
            out.append(Identity(
                name=row["name"], role=row.get("role") or "user",
                user_ref=row.get("user_ref") or "", source="legacy",
                legacy_id=int(row["id"]),
                cookies={str(k): str(v) for k, v in (cookies or {}).items()},
                headers=headers, tokens=tokens,
                scopes=list(full.get("scopes") or []),
                storage_state=state if isinstance(state, dict) and state else None))
        return out

    def _robust_identities(self) -> list[Identity]:
        out: list[Identity] = []
        try:
            rows = self.db.list_robust_auth_profiles(self.program_id, limit=200)
        except Exception:
            rows = []
        for row in rows:
            pid = int(row["id"])
            session = None
            try:
                session = self.db.get_session_state(pid)
            except Exception:
                session = None
            cookies = dict(row.get("cookies") or {})
            headers = dict(row.get("headers") or {})
            tokens: dict[str, str] = {}
            if session and session.get("is_valid"):
                cookies = dict(session.get("cookies") or cookies)
                headers = dict(session.get("headers") or headers)
                tokens = dict(session.get("tokens") or {})
            meta = row.get("metadata") or {}
            role = str(meta.get("role") or "user")
            out.append(Identity(
                name=row["name"], role=meta.get("role", role),
                user_ref=str(meta.get("user_ref") or row.get("username") or ""),
                source="robust", profile_id=pid,
                cookies={str(k): str(v) for k, v in cookies.items()},
                headers={str(k): str(v) for k, v in headers.items()},
                tokens={str(k): str(v) for k, v in tokens.items()},
                auth_type=row.get("auth_type") or "",
                metadata=meta))
        return out

    def list_identities(self, refresh: bool = False) -> list[Identity]:
        if self._cache is not None and not refresh:
            return list(self._cache)
        merged: dict[str, Identity] = {}
        for ident in self._legacy_identities():
            merged[ident.name] = ident
        for ident in self._robust_identities():
            existing = merged.get(ident.name)
            if existing is None:
                merged[ident.name] = ident
            else:
                # Same name in both stores: robust wins for auth material,
                # keep legacy role/user_ref bookkeeping.
                ident.user_ref = ident.user_ref or existing.user_ref
                ident.legacy_id = existing.legacy_id
                if existing.storage_state:
                    ident.storage_state = existing.storage_state
                merged[ident.name] = ident
        self._cache = list(merged.values())
        return list(self._cache)

    def get(self, name: str) -> Identity | None:
        for ident in self.list_identities():
            if ident.name == name:
                return ident
        return None

    def get_by_id(self, profile_id: int) -> Identity | None:
        for ident in self.list_identities():
            if ident.profile_id == profile_id or ident.legacy_id == profile_id:
                return ident
        return None

    def by_role(self, role: str) -> list[Identity]:
        return [i for i in self.list_identities() if i.role == role]

    async def ensure_session(self, identity: Identity) -> bool:
        """(Re)login a robust identity when needed; legacy needs no login."""
        if identity.source != "robust" or identity.profile_id is None:
            return identity.has_auth
        from .session_manager import SessionManager

        manager = SessionManager(self.db, self.program_id)
        if await manager.ensure_valid_session(identity.profile_id):
            self._refresh_one(identity, manager)
            return True
        if await manager.login(identity.profile_id):
            self._refresh_one(identity, manager)
            return True
        return identity.has_auth

    def _refresh_one(self, identity: Identity, manager) -> None:
        session = manager.get_session(identity.profile_id)  # type: ignore[arg-type]
        if session:
            identity.cookies = dict(session.cookies)
            identity.headers = dict(session.headers)
            identity.tokens = dict(session.tokens)

    async def client_for(self, identity: Identity | None, *,
                         timeout: float = 15.0, transport=None,
                         extra_headers: dict[str, str] | None = None,
                         follow_redirects: bool = True) -> httpx.AsyncClient:
        """Create an httpx client carrying ``identity`` (or anonymous)."""
        headers = {"User-Agent": "enumerator/1.0"}
        cookies: dict[str, str] = {}
        if identity is not None:
            headers.update(identity.auth_headers(extra_headers))
            cookies = dict(identity.cookies)
        elif extra_headers:
            headers.update(extra_headers)
        return httpx.AsyncClient(timeout=timeout, follow_redirects=follow_redirects,
                                 headers=headers, cookies=cookies,
                                 transport=transport)


__all__ = ["Identity", "IdentityPool", "totp"]
