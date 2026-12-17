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
import re
import secrets
import struct
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any, cast
from urllib.parse import urljoin, urlparse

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


class _FormParser(HTMLParser):
    """Minimal form extractor for disposable-account discovery."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.links: list[str] = []
        self._current: dict | None = None
        self._textarea: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag.lower() == "form":
            self._current = {"action": attr.get("action", ""),
                             "method": (attr.get("method") or "GET").upper(),
                             "fields": []}
        elif tag.lower() == "input" and self._current is not None and attr.get("name"):
            self._current["fields"].append(
                {"name": attr["name"], "type": (attr.get("type") or "text").lower(),
                 "value": attr.get("value", ""),
                 "maxlength": attr.get("maxlength", "")})
        elif (tag.lower() == "textarea" and self._current is not None
              and attr.get("name")):
            self._textarea = {"name": attr["name"], "type": "textarea",
                              "value": "", "maxlength": attr.get("maxlength", "")}
            self._current["fields"].append(self._textarea)

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea["value"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "textarea":
            self._textarea = None
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None
            self._textarea = None


def _extract_links(html: str) -> list[str]:
    """Return href targets found in ``html`` (case-insensitive parsing)."""
    parser = _FormParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        return []
    return parser.links


_CRED_CHANGE_FIELDS = {"oldpw", "old_pw", "oldpassword", "old_password",
                       "current_password", "currentpassword", "current_pw",
                       "password_old"}


def _is_credential_change_form(form: dict) -> bool:
    """True for change-password forms (oldpw + new pw fields).

    Such forms carry password fields but are neither login nor register
    forms; accepting one as the login form (its page is linked from
    authenticated home pages) poisons the stored profile metadata
    (login_url/field names point at profile editing), which then makes
    every later re-login silently unauthenticated.
    """
    for f in form.get("fields") or []:
        lname = str(f.get("name") or "").lower().replace("-", "_")
        if lname in _CRED_CHANGE_FIELDS or "oldpw" in lname:
            return True
    return False


def _auth_form(html: str, page_url: str) -> dict | None:
    """Return the first form containing a password field, or None."""
    parser = _FormParser()
    try:
        parser.feed(html or "")
    except Exception:
        return None
    for form in parser.forms:
        if _is_credential_change_form(form):
            continue
        if any(f["type"] == "password" for f in form["fields"]):
            form["url"] = urljoin(page_url, form["action"]) if form["action"] else page_url
            return form
    return None


def _field_names(form: dict) -> tuple[str, str]:
    """Pick username/email and password field names from a parsed form."""
    user_field = ""
    pass_field = ""
    for f in form["fields"]:
        name = f["name"].lower()
        if f["type"] == "password" and not pass_field:
            pass_field = f["name"]
        elif not user_field and (f["type"] == "email"
                                 or name in ("username", "user", "email",
                                             "login", "identity")):
            user_field = f["name"]
    if not user_field:
        for f in form["fields"]:
            if f["type"] in ("text", "email", "") and f["name"].lower() not in (
                    "csrf_token", "_token", "token"):
                user_field = f["name"]
                break
    return user_field, pass_field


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
        """(Re)login a robust identity when needed; legacy needs no login.

        Returns True only when the stored session validated or a fresh
        login succeeded *and* actual auth material is present. A stored
        session flag or stale loaded cookies alone must never read as
        authenticated: engines build clients from this identity, so a
        silent False positive here turns every later probe into an
        anonymous request. (Callers that ignore the result still send
        whatever cookies the identity carries.)
        """
        if identity.source != "robust" or identity.profile_id is None:
            return identity.has_auth
        from .session_manager import SessionManager

        def _material() -> bool:
            return bool(identity.cookies or identity.headers or identity.tokens)

        manager = SessionManager(self.db, self.program_id)
        if await manager.ensure_valid_session(identity.profile_id):
            self._refresh_one(identity, manager)
            if _material():
                return True
        if await manager.login(identity.profile_id):
            self._refresh_one(identity, manager)
            return _material()
        return False

    async def ensure_disposable_identity(
            self, base_url: str, *, scope=None, transport=None,
            username: str | None = None, password: str | None = None,
            login_url: str | None = None,
            register_url: str | None = None,
            entry_candidates: list[str] | None = None,
            verify: bool = True,
            name: str = "disposable-test") -> Identity | None:
        """Best-effort disposable test account for authenticated discovery.

        Reuses an existing identity named ``name`` when it already has auth
        material. Otherwise probes, in order: explicit ``login_url`` /
        ``register_url``, discovered app-entry ``entry_candidates`` (URLs
        derived from links found on crawled pages — entry pages often only
        link onward to the real auth form, so one further link hop is
        followed), then conventional login/register paths under
        ``base_url`` (in scope only). Registers a throwaway account if a
        register form is found, logs in, and persists the result as a
        robust auth profile + session state. Returns None when no
        authenticated session could be obtained — callers must treat that
        as "continue anonymously", never as a fatal error.
        """
        base_url = (base_url or "").rstrip("/") + "/"

        def _in_scope(url: str) -> bool:
            if scope is None:
                return True
            try:
                return bool(scope.is_in_scope(urlparse(url).hostname or ""))
            except Exception:
                return True

        if not _in_scope(base_url):
            return None

        existing = self.get(name)
        if existing is not None:
            try:
                if await self.ensure_session(existing) and existing.has_auth:
                    return existing
            except Exception:
                pass
            if existing.has_auth:
                return existing

        username = cast(str, username or f"enumtest{self.program_id}@example.com")
        password = password or ("EnumTest-" + secrets.token_urlsafe(12))
        entries = [u for u in (entry_candidates or []) if u and _in_scope(u)]
        login_candidates = ([login_url] if login_url else []) + entries + [
            urljoin(base_url, p) for p in
            ("login", "signin", "sign-in", "auth/login", "account/login")]
        register_candidates = ([register_url] if register_url else []) + entries + [
            urljoin(base_url, p) for p in
            ("register", "signup", "sign-up", "auth/register",
             "account/register")]

        found_login: dict | None = None
        found_register: dict | None = None
        cookies: dict[str, str] = {}
        user_field, pass_field = "username", "password"
        extra_fields: dict[str, str] = {}

        def _fill(form: dict) -> tuple[dict[str, str], str, str, str]:
            data: dict[str, str] = {}
            u_field, p_field = _field_names(form)
            effective: str = cast(str, username)

            def _constrain(value: str, field: dict) -> str:
                # Respect short username fields (e.g. uid maxlength=16):
                # an email-shaped default is rejected by such apps.
                try:
                    limit = int(field.get("maxlength") or 0)
                except (TypeError, ValueError):
                    limit = 0
                if limit and len(value) > limit:
                    cand = re.sub(r"[^A-Za-z0-9_.-]", "", value)[:limit]
                    return cand or value[:limit]
                return value

            for f in form["fields"]:
                fname = f["name"]
                lname = fname.lower()
                if f["type"] in ("submit", "button", "checkbox", "radio", "file"):
                    continue
                if fname == p_field or "password" in lname or "passwd" in lname:
                    data[fname] = password
                elif fname == u_field or lname in (
                        "username", "user", "email", "login", "identity",
                        "name", "fullname", "full_name"):
                    data[fname] = _constrain(cast(str, username), f)
                    if fname == u_field:
                        effective = data[fname]
                elif f["type"] == "hidden":
                    data[fname] = f.get("value", "")
                elif f["type"] == "email":
                    data[fname] = cast(str, username)
                    if fname == u_field:
                        effective = data[fname]
                elif "confirm" in lname:
                    data[fname] = password
                else:
                    data[fname] = f.get("value", "") or _constrain(cast(str, username), f)
                    if fname == u_field:
                        effective = data[fname]
            return data, u_field or "username", p_field or "password", effective

        try:
            async with httpx.AsyncClient(
                    timeout=10.0, follow_redirects=True, transport=transport,
                    verify=verify,
                    headers={"User-Agent": "enumerator/1.0"}) as client:
                async def _probe(candidates: list[str],
                                 kind: str = "") -> dict | None:
                    # Breadth-first over candidates, following same-scope
                    # links up to two hops: entry pages commonly only link
                    # onward (consent page -> instance home -> login form).
                    words = (("login", "signin", "sign-in", "auth", "logon")
                             if kind == "login" else
                             ("register", "signup", "sign-up", "join",
                              "account", "create"))
                    queue: list[tuple[str, int]] = [
                        (u, 0) for u in candidates if u and _in_scope(u)]
                    visited: set[str] = set()
                    fetched = 0
                    fallback: dict | None = None
                    while queue and fetched < 12:
                        url, depth = queue.pop(0)
                        if url in visited:
                            continue
                        visited.add(url)
                        try:
                            resp = await client.get(url)
                        except Exception:
                            continue
                        if resp.status_code != 200:
                            continue
                        fetched += 1
                        form = _auth_form(resp.text or "", str(resp.url))
                        if form is not None:
                            page_path = urlparse(str(resp.url)).path.lower()
                            if not kind or any(w in page_path for w in words):
                                return form
                            # Wrong-kind form (e.g. login form found while
                            # probing for registration): keep as fallback
                            # but keep searching for a kind-matching page.
                            if fallback is None:
                                fallback = form
                        if depth >= 2:
                            continue
                        discovered: list[tuple[str, int]] = []
                        for href in _extract_links(resp.text or ""):
                            nxt = urljoin(str(resp.url), href).split("#", 1)[0]
                            if not _in_scope(nxt) or nxt in visited:
                                continue
                            parsed = urlparse(nxt)
                            if parsed.scheme not in ("http", "https"):
                                continue
                            path = parsed.path.lower()
                            clean = re.sub(
                                r"\.(gtl|html?|php|aspx?|jsp)$", "", path)
                            tokens = [t for t in re.split(r"[^a-z0-9]+", clean) if t]
                            if (any(w in path for w in words)
                                    or len(tokens) <= 2):
                                discovered.append((nxt, depth + 1))
                        # Frontier-first: links discovered on the current
                        # (highest-ranked) page are probed before the
                        # remaining seed candidates, so a long ranked
                        # candidate list cannot starve the entry chain
                        # (e.g. /start -> instance home -> login form).
                        queue[0:0] = discovered
                    return fallback

                async def _submit(form: dict, data: dict[str, str]) -> None:
                    # Honor the form method: GET forms (common in legacy
                    # apps) declare parameters in the query string and
                    # ignore POST bodies.
                    if (form.get("method") or "GET").upper() == "GET":
                        await client.get(form["url"], params=data)
                    else:
                        await client.post(form["url"], data=data)

                if not register_url:
                    found_register = await _probe(register_candidates, "register")
                elif _in_scope(register_url):
                    try:
                        resp = await client.get(register_url)
                        if resp.status_code == 200:
                            found_register = _auth_form(
                                resp.text or "", str(resp.url))
                    except Exception:
                        found_register = None
                if found_register is not None:
                    data, u_f, p_f, effective = _fill(found_register)
                    try:
                        await _submit(found_register, data)
                    except Exception:
                        pass
                    cookies = dict(client.cookies)
                    user_field, pass_field = u_f, p_f
                    if effective:
                        username = effective

                if not login_url:
                    found_login = None
                    if found_register is not None and cookies:
                        # Registration already established a session, so
                        # authenticated pages no longer link to a login
                        # form (and credential-change forms on them must
                        # not be mistaken for one). Discover the login
                        # form sibling to the register form instead, so
                        # the persisted profile metadata (login_url and
                        # field names) describes a real re-login.
                        reg_url = found_register.get("url") or ""
                        if reg_url:
                            sibling = [urljoin(reg_url, p) for p in
                                       ("login", "signin", "sign-in")]
                            found_login = await _probe(sibling, "login")
                    if found_login is None:
                        found_login = await _probe(login_candidates, "login")
                elif _in_scope(login_url):
                    try:
                        resp = await client.get(login_url)
                        if resp.status_code == 200:
                            found_login = _auth_form(resp.text or "", str(resp.url))
                    except Exception:
                        found_login = None

                target = found_login or found_register
                if target is not None:
                    data, u_f, p_f, effective = _fill(target)
                    # Preserve hidden fields (e.g. CSRF tokens from the page).
                    for f in target["fields"]:
                        if f["type"] == "hidden" and f.get("value"):
                            data.setdefault(f["name"], f["value"])
                    try:
                        await _submit(target, data)
                    except Exception:
                        pass
                    cookies = dict(client.cookies) or cookies
                    user_field, pass_field = u_f, p_f
                    if effective:
                        username = effective
                    extra_fields = {k: v for k, v in data.items()
                                    if k not in (user_field, pass_field)}
        except Exception:
            return None

        if not cookies:
            return None

        resolved_login_url = (
            (found_login or {}).get("url") or login_url
            or (found_register or {}).get("url") or "")
        metadata = {"role": "user", "disposable": True,
                    "username_field": user_field,
                    "password_field": pass_field,
                    "login_method": (target or found_register or {}).get(
                        "method", "POST"),
                    "login_fields": extra_fields}
        try:
            profile_id = self.db.add_robust_auth_profile(
                self.program_id, name, auth_type="form",
                login_url=resolved_login_url, username=username,
                password=password, cookies=cookies,
                metadata=metadata)
            self.db.save_session_state(
                profile_id, cookies=cookies, headers={}, tokens={},
                is_valid=True, metadata={"disposable": True})
        except Exception:
            return None
        self._cache = None
        ident = self.get(name)
        if ident is not None:
            ident.cookies = dict(cookies)
            return ident
        return Identity(name=name, role="user", user_ref=username,
                        source="robust", profile_id=profile_id,
                        cookies=dict(cookies), auth_type="form",
                        metadata=metadata)

    def _refresh_one(self, identity: Identity, manager) -> None:
        session = manager.get_session(identity.profile_id)  # type: ignore[arg-type]
        if session:
            # Never wipe existing material with an empty session field:
            # a poisoned/empty stored session must not displace the
            # cookies the identity was loaded with.
            if session.cookies:
                identity.cookies = dict(session.cookies)
            if session.headers:
                identity.headers = dict(session.headers)
            if session.tokens:
                identity.tokens = dict(session.tokens)

    async def client_for(self, identity: Identity | None, *,
                         timeout: float = 15.0, transport=None,
                         extra_headers: dict[str, str] | None = None,
                         follow_redirects: bool = True,
                         verify: bool = True) -> httpx.AsyncClient:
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
                                 verify=verify,
                                 transport=transport)


__all__ = ["Identity", "IdentityPool", "totp"]
