"""Session management for authenticated scanning with AuthProfile and SessionState."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
from cryptography.fernet import Fernet

from ...core.crypto_store import load_key
from ...core.db import Database


@dataclass
class AuthSessionData:
    """In-memory session data for authenticated scanning."""
    profile_id: int
    cookies: dict[str, str]
    headers: dict[str, str]
    tokens: dict[str, str]
    expires_at: datetime | None
    is_valid: bool
    last_refresh: float


class SessionManager:
    """Manages authenticated scanning sessions with persistence, auto-refresh, and rotation."""

    def __init__(
        self,
        db: Database,
        program_id: int,
        default_timeout: float = 30.0,
        max_concurrent_refresh: int = 3,
        transport=None,
    ):
        self.db = db
        self.program_id = program_id
        self.default_timeout = default_timeout
        self.max_concurrent_refresh = max_concurrent_refresh
        self.transport = transport
        self._sessions: dict[int, AuthSessionData] = {}
        self._refresh_semaphore = asyncio.Semaphore(max_concurrent_refresh)
        self._refresh_tasks: dict[int, asyncio.Task] = {}

    def _fernet(self) -> Fernet:
        return Fernet(load_key())

    def load_profile_session(self, profile_id: int) -> AuthSessionData | None:
        """Load session state from database into memory."""
        row = self.db.get_session_state(profile_id)
        if not row or not row.get("is_valid"):
            return None

        cookies = row.get("cookies", {})
        headers = row.get("headers", {})
        tokens = row.get("tokens", {})
        if not cookies and not headers and not tokens:
            # A stored "valid" session with no auth material at all is a
            # poisoned record (e.g. an earlier login that saved an empty
            # jar): treat it as absent so callers attempt a real login
            # instead of silently continuing unauthenticated.
            return None
        expires_at = row.get("expires_at")
        expires_dt = None
        if expires_at:
            try:
                expires_dt = datetime.fromisoformat(expires_at)
            except Exception:
                pass

        session = AuthSessionData(
            profile_id=profile_id,
            cookies=cookies,
            headers=headers,
            tokens=tokens,
            expires_at=expires_dt,
            is_valid=row.get("is_valid", True),
            last_refresh=time.time(),
        )
        self._sessions[profile_id] = session
        return session

    def get_session(self, profile_id: int) -> AuthSessionData | None:
        """Get session from memory or load from database."""
        if profile_id in self._sessions:
            session = self._sessions[profile_id]
            if session.is_valid:
                return session
            else:
                del self._sessions[profile_id]
        return self.load_profile_session(profile_id)

    async def create_client(
        self,
        profile_id: int,
        timeout: float | None = None,
        extra_headers: dict[str, str] | None = None,
        transport=None,
    ) -> httpx.AsyncClient:
        """Create an httpx client with session authentication applied."""
        session = self.get_session(profile_id)
        if not session:
            raise ValueError(f"No valid session for profile {profile_id}")

        headers = dict(session.headers)
        if extra_headers:
            headers.update(extra_headers)

        cookies = dict(session.cookies)

        # Add bearer token if present
        if "access_token" in session.tokens:
            headers.setdefault("Authorization", f"Bearer {session.tokens['access_token']}")

        return httpx.AsyncClient(
            timeout=timeout or self.default_timeout,
            follow_redirects=True,
            cookies=cookies,
            headers=headers,
            transport=transport or self.transport,
        )

    async def refresh_session(self, profile_id: int) -> bool:
        """Refresh the session using the profile's refresh configuration."""
        async with self._refresh_semaphore:
            profile = self.db.get_robust_auth_profile(self.program_id, profile_id)
            if not profile:
                return False

            if not profile.get("auto_refresh", True):
                return False

            refresh_url = profile.get("refresh_url", "")
            if not refresh_url:
                return False

            session = self.get_session(profile_id)
            if not session:
                return False

            try:
                async with httpx.AsyncClient(timeout=self.default_timeout,
                                             transport=self.transport) as client:
                    method = profile.get("refresh_method", "POST")
                    body = profile.get("refresh_body", {})
                    headers = dict(session.headers)
                    cookies = dict(session.cookies)

                    # Add current refresh token if available
                    if "refresh_token" in session.tokens:
                        body = dict(body)
                        body["refresh_token"] = session.tokens["refresh_token"]

                    if method.upper() == "POST":
                        response = await client.post(
                            refresh_url, json=body, headers=headers, cookies=cookies
                        )
                    else:
                        response = await client.request(
                            method, refresh_url, json=body, headers=headers, cookies=cookies
                        )

                    if response.status_code != 200:
                        return False

                    data = response.json()
                    new_tokens = {}
                    if "access_token" in data:
                        new_tokens["access_token"] = data["access_token"]
                    if "refresh_token" in data:
                        new_tokens["refresh_token"] = data["refresh_token"]
                    if "id_token" in data:
                        new_tokens["id_token"] = data["id_token"]

                    # Update session
                    session.tokens.update(new_tokens)
                    session.last_refresh = time.time()

                    # Calculate expiry
                    expires_at = None
                    if "expires_in" in data:
                        expires_at = datetime.now(UTC).timestamp() + data["expires_in"]
                        expires_at = datetime.fromtimestamp(expires_at, UTC).isoformat()
                    elif profile.get("session_ttl"):
                        expires_at = (
                            datetime.now(UTC)
                            .replace(microsecond=0)
                            .isoformat()
                        )

                    # Save to database
                    self.db.save_session_state(
                        profile_id=profile_id,
                        cookies=session.cookies,
                        headers=session.headers,
                        tokens=session.tokens,
                        expires_at=expires_at,
                        is_valid=True,
                    )
                    return True

            except Exception:
                return False

    async def verify_session(self, profile_id: int) -> bool:
        """Verify session is still valid by checking the verify_url."""
        profile = self.db.get_robust_auth_profile(self.program_id, profile_id)
        if not profile:
            return False

        verify_url = profile.get("verify_url", "")
        verify_selector = profile.get("verify_selector", "")

        if not verify_url:
            # No verify URL configured, check token expiry
            session = self.get_session(profile_id)
            if not session:
                return False
            return not (session.expires_at and session.expires_at < datetime.now(UTC))

        session = self.get_session(profile_id)
        if not session:
            return False

        try:
            async with httpx.AsyncClient(timeout=self.default_timeout,
                                         transport=self.transport) as client:
                headers = dict(session.headers)
                cookies = dict(session.cookies)
                if "access_token" in session.tokens:
                    headers.setdefault("Authorization", f"Bearer {session.tokens['access_token']}")

                response = await client.get(verify_url, headers=headers, cookies=cookies)
                if response.status_code != 200:
                    return False

                if verify_selector:
                    # Check for selector in response (CSS selector or text)
                    from html.parser import HTMLParser

                    class SelectorChecker(HTMLParser):
                        def __init__(self, selector: str):
                            super().__init__()
                            self.selector = selector
                            self.found = False
                            self.text_content = ""

                        def handle_data(self, data):
                            self.text_content += data
                            if self.selector.lower() in data.lower():
                                self.found = True

                    checker = SelectorChecker(verify_selector)
                    checker.feed(response.text)
                    return checker.found

                return True

        except Exception:
            return False

    async def ensure_valid_session(self, profile_id: int) -> bool:
        """Ensure session is valid, refreshing if necessary."""
        session = self.get_session(profile_id)
        if not session or not session.is_valid:
            return False

        # Check expiry
        if session.expires_at and session.expires_at < datetime.now(UTC):
            # Try to refresh
            return await self.refresh_session(profile_id)

        # Verify with verify_url if configured
        valid = await self.verify_session(profile_id)
        if not valid:
            # Try to refresh
            return await self.refresh_session(profile_id)

        return True

    async def login(self, profile_id: int,
                    login_url_override: str | None = None) -> bool:
        """Perform initial login using the profile's login configuration."""
        profile = self.db.get_robust_auth_profile(self.program_id, profile_id)
        if not profile:
            return False

        auth_type = profile.get("auth_type", "form")
        login_url = login_url_override or profile.get("login_url", "")

        if not login_url:
            return False

        session = AuthSessionData(
            profile_id=profile_id,
            cookies={},
            headers={},
            tokens={},
            expires_at=None,
            is_valid=False,
            last_refresh=time.time(),
        )

        try:
            async with httpx.AsyncClient(timeout=self.default_timeout,
                                         transport=self.transport) as client:
                if auth_type == "form":
                    # Form-based login (field names configurable via metadata)
                    meta = profile.get("metadata") or {}
                    username = profile.get("username", "")
                    password = profile.get("password", "")
                    user_field = meta.get("username_field", "username")
                    pass_field = meta.get("password_field", "password")
                    extra_fields = dict(meta.get("login_fields") or {})
                    csrf_name = meta.get("csrf_token_name", "")
                    if csrf_name and meta.get("csrf_token_url"):
                        try:
                            page = await client.get(meta["csrf_token_url"])
                            import re as _re
                            m = _re.search(
                                rf'name="{_re.escape(csrf_name)}"[^>]*value="([^"]+)"',
                                page.text or "")
                            if m:
                                extra_fields[csrf_name] = m.group(1)
                        except Exception:
                            pass
                    login_data = {user_field: username, pass_field: password,
                                  **extra_fields}
                    before_jar = dict(client.cookies)
                    if str(meta.get("login_method") or "POST").upper() == "GET":
                        response = await client.get(
                            login_url, params=login_data,
                            follow_redirects=True)
                    else:
                        response = await client.post(
                            login_url, data=login_data,
                            follow_redirects=True)
                    if response.status_code not in (200, 302):
                        return False

                    # Optional TOTP second factor (mfa_config.totp_secret +
                    # mfa_config.totp_url posted as configured form fields)
                    mfa_cfg = profile.get("mfa_config") or {}
                    if mfa_cfg.get("totp_secret") and mfa_cfg.get("totp_url"):
                        from .identity import totp as _totp

                        code = _totp(str(mfa_cfg["totp_secret"]))
                        totp_field = mfa_cfg.get("totp_field", "totp")
                        response = await client.post(
                            mfa_cfg["totp_url"],
                            data={totp_field: code}, follow_redirects=True)
                        if response.status_code not in (200, 302):
                            return False

                    # Cookies live in the client jar, not the final
                    # response: auth cookies are commonly set on a 302
                    # that is then followed, so response.cookies is
                    # usually empty here. A submission that changes no
                    # cookie almost certainly re-rendered the login page
                    # (failed credentials / wrong form) — not a session.
                    session.cookies = dict(client.cookies)
                    if not any(session.cookies.get(k) != before_jar.get(k)
                               for k in session.cookies):
                        return False

                    # Extract token if token_selector configured
                    token_selector = profile.get("token_selector", "")
                    if token_selector and response.text:
                        import re
                        # Try JSON path first
                        try:
                            data = response.json()
                            if token_selector in data:
                                session.tokens["access_token"] = data[token_selector]
                        except Exception:
                            # Try regex on text
                            match = re.search(token_selector, response.text)
                            if match:
                                session.tokens["access_token"] = match.group(1)

                elif auth_type == "header":
                    # Header-based auth (API key, etc.)
                    headers = profile.get("headers", {})
                    session.headers.update(headers)

                elif auth_type == "bearer":
                    # Bearer token from profile
                    password = profile.get("password", "")
                    if password:
                        session.tokens["access_token"] = password

                elif auth_type == "cookie":
                    # Cookie-based auth
                    cookies = profile.get("cookies", {})
                    session.cookies.update(cookies)

                elif auth_type == "oauth":
                    # OAuth2 password-grant / token endpoint (metadata-driven:
                    # token_url, client_id, client_secret, scope, grant_type)
                    meta = profile.get("metadata") or {}
                    token_url = meta.get("token_url") or login_url
                    if not token_url:
                        return False
                    response = await client.post(token_url, data={
                        "grant_type": meta.get("grant_type", "password"),
                        "username": profile.get("username", ""),
                        "password": profile.get("password", ""),
                        "client_id": meta.get("client_id", ""),
                        "client_secret": meta.get("client_secret", ""),
                        "scope": meta.get("scope", ""),
                    }, follow_redirects=True)
                    if response.status_code != 200:
                        return False
                    try:
                        data = response.json()
                    except Exception:
                        return False
                    for key in ("access_token", "refresh_token", "id_token"):
                        if key in data:
                            session.tokens[key] = data[key]
                    if "expires_in" in data:
                        profile = dict(profile)
                        profile["session_ttl"] = int(data["expires_in"])
                    session.cookies = dict(client.cookies) or dict(response.cookies)

                elif auth_type == "mfa":
                    # Use auth_type="form" with mfa_config.totp_* for the
                    # two-step form+TOTP flow; standalone MFA has no first factor.
                    return False

                # Calculate expiry
                expires_at = None
                if profile.get("session_ttl"):
                    expires_at = (
                        datetime.now(UTC)
                        .replace(microsecond=0)
                        .isoformat()
                    )

                session.is_valid = True
                session.last_refresh = time.time()

                # Save to database
                self.db.save_session_state(
                    profile_id=profile_id,
                    cookies=session.cookies,
                    headers=session.headers,
                    tokens=session.tokens,
                    expires_at=expires_at,
                    is_valid=True,
                )

                self._sessions[profile_id] = session
                return True

        except Exception:
            return False

    def start_auto_refresh(self, profile_id: int, interval: int = 300) -> asyncio.Task:
        """Start background task to auto-refresh session."""
        if profile_id in self._refresh_tasks:
            return self._refresh_tasks[profile_id]

        async def refresh_loop():
            while True:
                await asyncio.sleep(interval)
                try:
                    session = self.get_session(profile_id)
                    if not session or not session.is_valid:
                        break
                    # Check if refresh needed (within 5 minutes of expiry)
                    if session.expires_at:
                        time_left = (session.expires_at - datetime.now(UTC)).total_seconds()
                        if time_left > 300:
                            continue
                    await self.refresh_session(profile_id)
                except Exception:
                    break

        task = asyncio.create_task(refresh_loop())
        self._refresh_tasks[profile_id] = task
        return task

    def stop_auto_refresh(self, profile_id: int) -> None:
        """Stop background auto-refresh task."""
        if profile_id in self._refresh_tasks:
            self._refresh_tasks[profile_id].cancel()
            del self._refresh_tasks[profile_id]

    def rotate_session(self, profile_id: int) -> bool:
        """Rotate session - invalidate current and create new."""
        self.db.invalidate_session_state(profile_id)
        if profile_id in self._sessions:
            del self._sessions[profile_id]
        return True

    def get_all_sessions(self) -> dict[int, AuthSessionData]:
        """Get all loaded sessions."""
        return dict(self._sessions)

    def cleanup_expired(self) -> int:
        """Remove expired sessions from memory."""
        now = datetime.now(UTC)
        removed = 0
        for pid, session in list(self._sessions.items()):
            if session.expires_at and session.expires_at < now:
                del self._sessions[pid]
                removed += 1
        return removed


class RoleBasedTester:
    """Test endpoints with multiple auth roles for access control validation."""

    def __init__(self, db: Database, program_id: int, session_manager: SessionManager):
        self.db = db
        self.program_id = program_id
        self.session_manager = session_manager

    async def test_endpoint_access(
        self,
        url: str,
        method: str = "GET",
        roles: list[int] | None = None,
        expected_status: dict[int, int] | None = None,
    ) -> dict[int, dict]:
        """Test endpoint access for multiple roles."""
        if roles is None:
            profiles = self.db.list_robust_auth_profiles(self.program_id)
            roles = [p["id"] for p in profiles]

        results = {}
        for profile_id in roles:
            # Ensure valid session
            valid = await self.session_manager.ensure_valid_session(profile_id)
            if not valid:
                results[profile_id] = {
                    "status": "error",
                    "error": "No valid session",
                    "accessible": False,
                }
                continue

            try:
                client = await self.session_manager.create_client(profile_id)
                if method.upper() == "GET":
                    response = await client.get(url)
                elif method.upper() == "POST":
                    response = await client.post(url)
                elif method.upper() == "PUT":
                    response = await client.put(url)
                elif method.upper() == "DELETE":
                    response = await client.delete(url)
                elif method.upper() == "PATCH":
                    response = await client.patch(url)
                else:
                    response = await client.request(method, url)

                await client.aclose()

                accessible = response.status_code not in (401, 403)
                expected = expected_status.get(profile_id) if expected_status else None
                status_match = expected is None or response.status_code == expected

                results[profile_id] = {
                    "status": "success",
                    "status_code": response.status_code,
                    "accessible": accessible,
                    "expected_match": status_match,
                    "headers": dict(response.headers),
                }

            except Exception as e:
                results[profile_id] = {
                    "status": "error",
                    "error": str(e),
                    "accessible": False,
                }

        return results

    async def test_cross_role_access(
        self,
        endpoints: list[dict],
        baseline_role: int,
    ) -> list[dict]:
        """Test for privilege escalation across roles.

        For each endpoint, tests all roles and flags any case where a
        lower-privilege role can access an endpoint that a higher-privilege
        role can access but the lower role should not be permitted to.
        Role privilege order (low to high): viewer < operator < admin.
        """
        # Role privilege rank derived from static ROLES grants.
        _ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}

        profiles = self.db.list_robust_auth_profiles(self.program_id)
        profile_map = {p["id"]: p for p in profiles}

        def _rank(pid: int) -> int:
            name = str(profile_map.get(pid, {}).get("name", "viewer")).lower()
            for r, rank in _ROLE_RANK.items():
                if r in name:
                    return rank
            return 1

        # Test all roles against all endpoints, building an access matrix.
        access: dict[int, dict[int, dict]] = {}  # profile_id -> {endpoint_index: result}
        for profile in profiles:
            pid = profile["id"]
            access[pid] = {}
            for idx, endpoint in enumerate(endpoints):
                url = endpoint.get("url")
                if not isinstance(url, str):
                    access[pid][idx] = {"accessible": False, "error": "no url"}
                    continue
                method = endpoint.get("method", "GET")
                result = await self.test_endpoint_access(url, method, [pid])
                access[pid][idx] = result.get(pid, {})

        findings = []
        for idx, endpoint in enumerate(endpoints):
            url = endpoint.get("url")
            if not isinstance(url, str):
                continue
            method = endpoint.get("method", "GET")
            # Collect roles that can access this endpoint.
            accessible_roles = [
                pid for pid, res in ((p["id"], access[p["id"]].get(idx, {})) for p in profiles)
                if res.get("accessible", False)
            ]
            # For each accessible role, check if any lower-privilege role
            # can also access it (potential privilege escalation).
            for pid in accessible_roles:
                pid_rank = _rank(pid)
                for other_pid in accessible_roles:
                    if other_pid == pid:
                        continue
                    if _rank(other_pid) < pid_rank:
                        findings.append({
                            "url": url,
                            "method": method,
                            "higher_role": pid,
                            "higher_role_name": profile_map[pid].get("name"),
                            "lower_role": other_pid,
                            "lower_role_name": profile_map[other_pid].get("name"),
                            "privilege_escalation": True,
                            "status_code": access[other_pid][idx].get("status_code"),
                        })
        return findings


def create_session_manager(
    db: Database,
    program_id: int,
    **kwargs,
) -> SessionManager:
    """Factory function to create a SessionManager."""
    return SessionManager(db, program_id, **kwargs)