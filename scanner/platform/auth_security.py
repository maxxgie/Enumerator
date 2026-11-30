"""Authentication security analysis for captured login, reset, session, OAuth,
MFA, and JWT flows.

The engine is deliberately non-destructive: it analyzes captured flow steps and
never replays credentials or cracks secrets.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import jwt

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.scope import ProgramScope, ScopeError

AUTH_FLOW_KINDS = {
    "login", "registration", "reset", "session", "jwt", "oauth", "mfa",
}
SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "api-key",
    "proxy-authorization",
}
SENSITIVE_BODY_RE = re.compile(
    r"(?i)(password|passwd|pwd|token|access_token|refresh_token|secret|"
    r"client_secret|authorization|cookie|api_key|apikey)\s*[:=]\s*"
    r"([^\s,;&]+)")
SENSITIVE_CLAIM_KEYS = {
    "password", "passwd", "pwd", "token", "access_token", "refresh_token",
    "secret", "client_secret", "authorization", "cookie", "api_key", "apikey",
    "ssn", "social_security", "dob", "date_of_birth",
}
COMMON_SECRETS = {
    "secret", "changeme", "password", "123456", "12345678", "jwt",
    "supersecret", "test", "dev",
}
OVERREACH_SCOPES = {"*", "admin", "write", "full", "readwrite", "root"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


def _redact_text(value: str, limit: int = 2000) -> str:
    text = (value or "")[:limit]
    text = re.sub(r"(?i)(authorization\s*[:=]\s*)([^\s,;]+)",
                  r"\1<redacted>", text)
    text = re.sub(r"(?i)(cookie\s*[:=]\s*)([^\n]+)", r"\1<redacted>", text)
    text = re.sub(r"(?i)(set-cookie\s*[:=]\s*)([^\n]+)",
                  r"\1<redacted>", text)
    text = SENSITIVE_BODY_RE.sub(r"\1<redacted>", text)
    text = re.sub(r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
                  "<redacted>", text)
    return text


def _header(headers: dict | None, name: str) -> str:
    if not headers:
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value or "")
    return ""


def _cookie_pairs(set_cookie: str) -> list[dict]:
    pairs: list[dict] = []
    if not set_cookie:
        return pairs
    jar = SimpleCookie()
    try:
        jar.load(set_cookie)
    except Exception:  # noqa: BLE001
        return pairs
    for name, morsel in jar.items():
        pairs.append({"name": name, "value": morsel.value,
                      "attrs": {key: morsel[key] for key in morsel.keys()
                                if morsel[key]}})
    return pairs


def _request_cookie_values(step: dict) -> dict[str, str]:
    headers = (step.get("request") or {}).get("headers") or {}
    raw = _header(headers, "cookie")
    values: dict[str, str] = {}
    for part in raw.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name:
            values[name] = value
    return values


def _params(step: dict) -> dict[str, str]:
    request = step.get("request") or {}
    out: dict[str, str] = {}
    for key, value in parse_qsl(urlsplit(str(request.get("url") or "")).query,
                                keep_blank_values=True):
        out[key] = value
    body = request.get("body")
    if isinstance(body, dict):
        for key, value in body.items():
            out[str(key)] = str(value)
    elif isinstance(body, str):
        parsed = _json(body, None)
        if isinstance(parsed, dict):
            for key, value in parsed.items():
                out[str(key)] = str(value)
        else:
            for key, value in parse_qsl(body, keep_blank_values=True):
                out[key] = value
    return out


def _body_hash(step: dict) -> str:
    response = step.get("response") or {}
    return str(response.get("body_sha256") or _sha(str(response.get("body") or "")))


def _body_size(step: dict) -> int:
    response = step.get("response") or {}
    body = str(response.get("body") or "")
    return int(response.get("body_size") or len(body))


def _response_diff(left: dict, right: dict) -> dict:
    left_status = int((left.get("response") or {}).get("status") or 0)
    right_status = int((right.get("response") or {}).get("status") or 0)
    left_hash, right_hash = _body_hash(left), _body_hash(right)
    left_size, right_size = _body_size(left), _body_size(right)
    return {
        "status_changed": left_status != right_status,
        "body_changed": left_hash != right_hash,
        "length_changed": left_size != right_size,
        "left_status": left_status,
        "right_status": right_status,
        "left_size": left_size,
        "right_size": right_size,
    }


def _redact_claims(value):
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if str(key).lower() in SENSITIVE_CLAIM_KEYS:
                out[key] = "<redacted>"
            else:
                out[key] = _redact_claims(item)
        return out
    if isinstance(value, list):
        return [_redact_claims(item) for item in value]
    return value


@dataclass
class AuthSecurityEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "AuthSecurityEngine":
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)))

    def _cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("auth_security") if isinstance(
            data.get("auth_security"), dict) else {}
        settings = data.get("settings") if isinstance(
            data.get("settings"), dict) else {}
        return {"auth_security": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._cfg()
        if name in cfg["auth_security"]:
            return cfg["auth_security"][name]
        flat = f"auth_{name}"
        if flat in cfg["root"]:
            return cfg["root"][flat]
        if flat in cfg["settings"]:
            return cfg["settings"][flat]
        return default

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid auth flow URL: {url}")
        if not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope auth flow target: {host}")
        return host

    @staticmethod
    def _sanitize_step(step: dict) -> dict:
        if not isinstance(step, dict):
            return {}
        request = step.get("request") if isinstance(step.get("request"), dict) else {}
        response = step.get("response") if isinstance(step.get("response"), dict) else {}
        headers = {str(key): _redact_text(str(value))
                   for key, value in (request.get("headers") or {}).items()}
        response_headers = {str(key): _redact_text(str(value))
                            for key, value in (response.get("headers") or {}).items()}
        return {
            "name": str(step.get("name") or ""),
            "request": {
                "method": str(request.get("method") or "GET").upper(),
                "url": _redact_text(str(request.get("url") or "")),
                "headers": headers,
                "body": _redact_text(str(request.get("body") or "")),
            },
            "response": {
                "status": int(response.get("status") or 0),
                "headers": response_headers,
                "body": _redact_text(str(response.get("body") or "")),
                "body_sha256": str(response.get("body_sha256") or ""),
                "body_size": int(response.get("body_size") or 0),
            },
        }

    def capture_flow(self, kind: str, url: str,
                     steps: list | None = None) -> dict:
        kind = (kind or "").lower()
        if kind not in AUTH_FLOW_KINDS:
            raise ValueError(f"unknown auth flow kind: {kind}")
        self._guard(url)
        clean = [self._sanitize_step(step) for step in (steps or [])]
        safe_url = _redact_text(url)
        maximum = int(self._conf("max_flows", 20))
        if len(self.db.list_auth_flows(self.program_id, limit=maximum)) >= maximum:
            raise ValueError(f"auth flow limit reached: {maximum}")
        flow_id = self.db.record_auth_flow(self.program_id, kind, safe_url, clean)
        self.db.add_history(self.program_id, "auth_flow_captured", "cli",
                            {"flow_id": flow_id, "kind": kind, "url": safe_url})
        self._audit().write("auth_flow_captured", program_id=self.program_id,
                            flow_id=flow_id, kind=kind, url=safe_url)
        return self.db.get_auth_flow(self.program_id, flow_id)

    def _record(self, flow_id: int, rule: str, severity: str,
                evidence: dict) -> dict:
        evidence = dict(evidence)
        evidence.setdefault("flow_id", flow_id)
        evidence.setdefault("program_id", self.program_id)
        evidence.setdefault("timestamp", _now())
        observation_id = self.db.record_auth_observation(
            self.program_id, flow_id, rule, severity, evidence)
        return {"id": observation_id, "flow_id": flow_id, "rule": rule,
                "severity": severity, "evidence": evidence}

    def _check_session(self, flow_id: int, steps: list[dict]) -> list[dict]:
        out: list[dict] = []
        previous: dict[str, str] = {}
        for step in steps:
            name = str(step.get("name") or "").lower()
            request_headers = (step.get("request") or {}).get("headers") or {}
            response_headers = (step.get("response") or {}).get("headers") or {}
            set_cookie = _header(response_headers, "set-cookie")
            request_cookies = _request_cookie_values(step)
            if name in ("login", "authenticate", "signin") and request_cookies:
                previous.update(request_cookies)
            for cookie in _cookie_pairs(set_cookie):
                attrs = {str(key).lower() for key in cookie["attrs"]}
                if "secure" not in attrs:
                    out.append(self._record(flow_id, "session.cookie_weak",
                                            "medium", {
                                                "cookie": cookie["name"],
                                                "missing": "Secure",
                                                "step": name}))
                if "httponly" not in attrs:
                    out.append(self._record(flow_id, "session.cookie_weak",
                                            "medium", {
                                                "cookie": cookie["name"],
                                                "missing": "HttpOnly",
                                                "step": name}))
                if "samesite" not in attrs:
                    out.append(self._record(flow_id, "session.cookie_weak",
                                            "low", {
                                                "cookie": cookie["name"],
                                                "missing": "SameSite",
                                                "step": name}))
                if "max-age" not in attrs and "expires" not in attrs:
                    out.append(self._record(flow_id, "session.cookie_no_expiry",
                                            "low", {
                                                "cookie": cookie["name"],
                                                "step": name}))
                if name in ("login", "authenticate", "signin"):
                    old = previous.get(cookie["name"])
                    if old and old == cookie["value"]:
                        out.append(self._record(
                            flow_id, "session.rotation_missing", "medium", {
                                "cookie": cookie["name"], "step": name}))
                if name in ("logout", "signout"):
                    old = previous.get(cookie["name"])
                    if old and old == cookie["value"]:
                        out.append(self._record(
                            flow_id, "session.logout_not_invalidated", "high", {
                                "cookie": cookie["name"], "step": name}))
                previous[cookie["name"]] = cookie["value"]
            if not set_cookie and name in ("login", "authenticate", "signin"):
                previous.update(request_cookies)
        return out

    def _check_oauth(self, flow_id: int, steps: list[dict]) -> list[dict]:
        out: list[dict] = []
        params: dict[str, str] = {}
        host = ""
        for step in steps:
            params.update(_params(step))
            host = host or (urlsplit(
                str((step.get("request") or {}).get("url") or "")).hostname or "")
        if not params:
            return out
        if "redirect_uri" not in params:
            out.append(self._record(flow_id, "oauth.redirect_uri_missing",
                                    "medium", {"step_count": len(steps)}))
        elif host:
            redirect_host = (urlsplit(params["redirect_uri"]).hostname or "").lower()
            if redirect_host and redirect_host != host:
                out.append(self._record(
                    flow_id, "oauth.redirect_uri_mismatch", "high", {
                        "expected_host": host,
                        "redirect_host": redirect_host}))
        if "state" not in params:
            out.append(self._record(flow_id, "oauth.state_missing", "high",
                                    {"step_count": len(steps)}))
        if "code_challenge" not in params:
            out.append(self._record(flow_id, "oauth.pkce_missing", "medium",
                                    {"step_count": len(steps)}))
        scopes = [item for item in (params.get("scope") or "").split()
                  if item]
        overreach = sorted({scope for scope in scopes
                            if scope.lower() in OVERREACH_SCOPES})
        if overreach:
            out.append(self._record(flow_id, "oauth.scope_overreach", "medium",
                                    {"scopes": overreach}))
        return out

    def _check_mfa(self, flow_id: int, steps: list[dict]) -> list[dict]:
        out: list[dict] = []
        mfa_step = any(
            any(word in str(step.get("name") or "").lower()
                for word in ("mfa", "totp", "otp", "2fa"))
            or any(key in _params(step) for key in ("totp", "otp", "code"))
            for step in steps)
        login_success = any(
            str(step.get("name") or "").lower() in ("login", "authenticate", "signin")
            and 200 <= int((step.get("response") or {}).get("status") or 0) < 300
            for step in steps)
        if login_success and not mfa_step:
            out.append(self._record(flow_id, "mfa.bypass_indicator", "high",
                                    {"reason": "login succeeded without MFA step"}))
        for step in steps:
            name = str(step.get("name") or "").lower()
            status = int((step.get("response") or {}).get("status") or 0)
            if "enroll" in name and 200 <= status < 300:
                out.append(self._record(
                    flow_id, "mfa.enrollment_weakness", "medium", {
                        "step": name,
                        "reason": "enrollment succeeded without confirmation step"}))
        return out

    def _check_enumeration(self, flow_id: int, steps: list[dict]) -> list[dict]:
        candidates = [step for step in steps
                      if str(step.get("name") or "").lower()
                      in ("login", "authenticate", "signin", "reset", "register")]
        if len(candidates) < 2:
            return []
        diff = _response_diff(candidates[0], candidates[1])
        if not (diff["status_changed"] or diff["body_changed"]
                or diff["length_changed"]):
            return []
        return [self._record(flow_id, "enumeration.differential_response",
                             "medium", {
                                 "steps": [str(step.get("name") or "")
                                           for step in candidates[:2]],
                                 "diff": diff})]

    def analyze_flow(self, flow_id: int) -> dict:
        flow = self.db.get_auth_flow(self.program_id, int(flow_id))
        if flow is None:
            raise ValueError(f"unknown auth flow: {flow_id}")
        steps = flow.get("steps") or []
        observations = []
        observations.extend(self._check_session(int(flow_id), steps))
        observations.extend(self._check_oauth(int(flow_id), steps))
        observations.extend(self._check_mfa(int(flow_id), steps))
        observations.extend(self._check_enumeration(int(flow_id), steps))
        self.db.add_history(self.program_id, "auth_flow_analyzed", "cli",
                            {"flow_id": flow_id, "kind": flow.get("kind"),
                             "observations": len(observations)})
        self._audit().write("auth_flow_analyzed", program_id=self.program_id,
                            flow_id=flow_id, kind=flow.get("kind"),
                            observations=len(observations))
        return {"flow_id": int(flow_id), "kind": flow.get("kind"),
                "url": flow.get("url"), "observations": observations,
                "candidate": sum(1 for row in observations
                                 if row["severity"] in ("high", "medium"))}

    def analyze_jwt(self, token: str, secret: str | None = None) -> dict:
        token = (token or "").strip()
        if not token:
            raise ValueError("JWT token is required")
        token_hash = _sha(token)
        header: dict = {}
        claims: dict = {}
        issues: list[str] = []
        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:  # noqa: BLE001
            issues.append(f"jwt.header_invalid: {exc}")
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except Exception as exc:  # noqa: BLE001
            issues.append(f"jwt.payload_invalid: {exc}")
        alg = str(header.get("alg") or "").lower()
        if alg == "none":
            issues.append("jwt.alg_none")
        if alg.startswith("hs") and claims.get("kid"):
            issues.append("jwt.alg_hs_rs_confusion_indicator")
        verified = False
        if secret and alg and alg != "none" and bool(
                self._conf("jwt_verify_signature", True)):
            try:
                jwt.decode(token, secret, algorithms=[alg.upper()],
                           options={"verify_aud": False})
                verified = True
            except Exception as exc:  # noqa: BLE001
                issues.append(f"jwt.signature_invalid: {exc}")
        if secret and (len(secret) < 8 or secret.lower() in COMMON_SECRETS):
            issues.append("jwt.weak_secret_indicator")
        if "exp" not in claims:
            issues.append("jwt.exp_missing")
        elif int(claims.get("exp") or 0) > 0:
            lifetime = int(claims["exp"]) - int(claims.get("iat") or 0)
            if lifetime > 86400:
                issues.append("jwt.exp_too_long")
        if "nbf" in claims and int(claims["nbf"] or 0) > int(
                datetime.now(timezone.utc).timestamp()):
            issues.append("jwt.nbf_future")
        if not claims.get("iss"):
            issues.append("jwt.iss_missing")
        if not claims.get("aud"):
            issues.append("jwt.aud_missing")
        safe_claims = _redact_claims(claims)
        self.db.record_jwt_analysis(token_hash, alg, safe_claims, verified,
                                    issues)
        self.db.add_history(self.program_id, "jwt_analyzed", "cli",
                            {"token_hash": token_hash, "alg": alg,
                             "issues": issues})
        self._audit().write("jwt_analyzed", program_id=self.program_id,
                            token_hash=token_hash, alg=alg, issues=issues)
        return {"token_hash": token_hash, "alg": alg, "claims": safe_claims,
                "signature_verified": verified, "issues": issues}