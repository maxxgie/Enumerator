"""CSRF analysis engine (Phase 2b).

Default mode is *analysis only* (no state-changing requests):
  * token presence on state-changing forms/endpoints,
  * session-cookie SameSite posture parsed from stored Set-Cookie headers,
  * unsafe-method usage (GET performing state changes).

Exploit mode (``csrf.state_changing=true`` + explicit authorization + an
authenticated identity) replays a harmless canary submission *without* the
CSRF token and with a foreign ``Origin``/no ``Referer``; a finding is only
promoted when a read-back request proves the canary value was persisted.
That read-back oracle is what separates "token missing" heuristics from an
actually exploitable CSRF.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError

CSRF_FIELD_RE = __import__("re").compile(
    r"(?i)(csrf|xsrf|_token|authenticity_token|security_token|nonce|"
    r"request.?verification)")
__all__ = ["CsrfEngine", "parse_set_cookie", "samesite_posture"]
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
SESSION_COOKIE_RE = __import__("re").compile(
    r"(?i)^(session|sid|sess|connect\.sid|phpsessid|asp\.net_sessionid|"
    r"__session|auth|token|jwt)")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def parse_set_cookie(header: str) -> dict:
    """Parse one Set-Cookie value into name + attributes (value redacted)."""
    parts = [p.strip() for p in (header or "").split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return {}
    name, _value = parts[0].split("=", 1)
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[part.strip().lower()] = "true"
    return {"name": name.strip(), "attrs": attrs}


def samesite_posture(set_cookie_headers: list[str]) -> list[dict]:
    """Assess SameSite posture of session-like cookies."""
    out: list[dict] = []
    for header in set_cookie_headers:
        parsed = parse_set_cookie(header)
        if not parsed or not SESSION_COOKIE_RE.search(parsed["name"]):
            continue
        attrs = parsed["attrs"]
        same_site = str(attrs.get("samesite") or "").lower()
        secure = "secure" in attrs
        if same_site == "none" and not secure:
            verdict = "weak"
            reason = "SameSite=None without Secure"
        elif same_site == "none":
            verdict = "relies_on_token"
            reason = "SameSite=None (token protection required)"
        elif same_site in ("lax", "strict"):
            verdict = "protected"
            reason = f"SameSite={same_site.title()}"
        else:
            verdict = "missing"
            reason = "no SameSite attribute (browser default Lax applies)"
        out.append({"cookie": parsed["name"], "samesite": same_site or None,
                    "secure": secure, "verdict": verdict, "reason": reason})
    return out


@dataclass
class CsrfEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None) -> CsrfEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _csrf_cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("csrf") if isinstance(data.get("csrf"), dict) else {}
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        return {"csrf": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._csrf_cfg()
        if name in cfg["csrf"]:
            return cfg["csrf"][name]
        flat = f"csrf_{name}"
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
            raise ScopeError(f"invalid csrf target: {url}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope csrf target: {host}")
        return host

    def _state_changing(self) -> bool:
        return bool(self._conf("state_changing", False))

    # ---- discovery ---------------------------------------------------------
    def discover_targets(self, limit: int = 200) -> list[dict]:
        targets: list[dict] = []
        for form in self.db.list_crawl_forms(self.program_id, limit=limit):
            method = str(form.get("method") or "GET").upper()
            targets.append({"kind": "form", "url": form.get("action") or "",
                            "method": method,
                            "fields": form.get("fields") or [],
                            "form_id": form.get("id")})
        for ep in self.db.list_api_endpoints(self.program_id, limit=limit):
            method = str(ep.get("method") or "GET").upper()
            targets.append({"kind": "endpoint", "url": ep.get("path") or "",
                            "method": method, "fields": ep.get("params") or [],
                            "endpoint_id": ep.get("id")})
        return targets

    @staticmethod
    def _token_field(fields: list) -> str:
        for f in fields or []:
            if isinstance(f, dict):
                name = str(f.get("name") or "")
                if CSRF_FIELD_RE.search(name):
                    return name
            elif isinstance(f, str) and CSRF_FIELD_RE.search(f):
                return f
        return ""

    def analyze(self, limit: int = 200, promote: bool = True) -> dict:
        """Offline analysis from crawled forms/endpoints + stored cookies."""
        targets = self.discover_targets(limit=limit)
        posture = self._cookie_posture()
        findings: list[dict] = []
        results: list[dict] = []
        for target in targets:
            method = target["method"]
            token = self._token_field(target["fields"])
            unsafe = method in UNSAFE_METHODS
            reasons: list[str] = []
            severity = "medium"
            if unsafe and not token:
                reasons.append("state-changing request has no CSRF token field")
            posture_weak = [p for p in posture
                            if p["verdict"] in ("weak", "missing")]
            if method == "GET" and target["kind"] == "form" and not token \
                    and posture_weak:
                # Tokenless GET forms are state-changing by query string
                # alone; with a cookie that lacks SameSite protection a
                # cross-site GET is enough to trigger them.
                reasons.append("tokenless GET form submission relies only "
                               "on session cookie posture: "
                               + "; ".join(p["reason"] for p in posture_weak))
            session_weak = [p for p in posture if p["verdict"] in ("weak", "missing")
                            and unsafe and not token]
            if session_weak:
                reasons.append("session cookie posture: "
                               + "; ".join(p["reason"] for p in session_weak))
            status = "candidate" if reasons else "negative"
            result = {"target": target, "method": method, "token_field": token,
                      "status": status, "reasons": reasons,
                      "cookie_posture": posture}
            results.append(result)
            if status == "candidate" and promote:
                findings.append(self._promote(result, severity, "low"))
        self.db.add_history(self.program_id, "csrf_analysis_run", "cli",
                            {"targets": len(targets), "candidates": len(findings)})
        self._audit().write("csrf_analysis_run", program_id=self.program_id,
                            targets=len(targets), candidates=len(findings))
        return {"targets": len(targets), "candidates": len(findings),
                "cookie_posture": posture, "results": results,
                "findings": findings}

    def _cookie_posture(self) -> list[dict]:
        headers: list[str] = []
        try:
            for row in self.db.list_web_urls(self.program_id, limit=500):
                hdrs = row.get("headers") or {}
                if isinstance(hdrs, dict):
                    for key in ("set-cookie", "Set-Cookie"):
                        if hdrs.get(key):
                            headers.append(str(hdrs[key]))
                elif isinstance(hdrs, str) and "set-cookie" in hdrs.lower():
                    headers.append(hdrs)
        except Exception:
            pass
        return samesite_posture(headers)

    def _promote(self, result: dict, severity: str, confidence: str) -> dict:
        target = result["target"]
        location = str(target.get("url") or "csrf")
        blob = json.dumps(result, default=str)
        evidence_id = self.db.create_evidence(
            self.program_id, "csrf-test", f"csrf/{_sha(blob)[:16]}.json",
            _sha(blob), len(blob), mime="application/json",
            metadata={"kind": "csrf", "url": location})
        finding_id = self.db.create_finding_from_candidate(
            self.program_id,
            {"title": f"Potential CSRF at {location}", "class": "csrf",
             "severity": severity, "confidence": confidence,
             "location": location},
            evidence_id=str(evidence_id))
        return {"finding_id": finding_id, "evidence_id": evidence_id,
                "url": location, "severity": severity, "confidence": confidence}

    # ---- exploit proof (opt-in) -------------------------------------------
    async def probe_exploit(self, page_url: str, action_url: str,
                            identity_name: str | None = None,
                            authorized: bool = False,
                            token_field: str | None = None,
                            canary_field: str = "name",
                            readback_url: str | None = None) -> dict:
        """Replay a canary submission without token + foreign Origin.

        Only runs when authorized *and* ``csrf.state_changing=true``.
        Confirmed only when read-back proves the canary persisted.
        """
        if not authorized:
            return {"status": "skipped", "reason": "explicit authorization required"}
        if not self._state_changing():
            return {"status": "skipped",
                    "reason": "state-changing probes disabled (set csrf.state_changing=true)"}
        canary = f"enumerator-csrf-{secrets.token_hex(4)}"
        from ..auth.identity import IdentityPool

        pool = IdentityPool(self.db, self.program_id)
        identity = pool.get(identity_name) if identity_name else None
        if identity is not None:
            await pool.ensure_session(identity)
        self._guard(action_url)
        limits = httpx.Limits(max_connections=5, max_keepalive_connections=5)
        async with httpx.AsyncClient(
                timeout=float(self._conf("request_timeout", 15.0)),
                follow_redirects=False, transport=self.transport,
                cookies=dict(identity.cookies) if identity else None,
                headers={**(identity.auth_headers() if identity else {}),
                         "Origin": "https://evil.example.test",
                         "User-Agent": str(self._conf("user_agent", "enumerator-csrf-probe"))},
                limits=limits) as client:
            # 1) fetch the form page (learns whether a token field exists)
            page = await client.get(page_url)
            body = page.text or ""
            # Locate the form for action_url on the page and honor its
            # method + default fields: many state-changing forms are GET
            # (legacy apps declare parameters in the query string and
            # ignore POST bodies), so always POSTing made this probe
            # inconclusive against them. Without a matching form, fall
            # back to the legacy POST {canary_field: canary} submission.
            from urllib.parse import urljoin as _urljoin

            from ..auth.identity import _FormParser
            parser = _FormParser()
            try:
                parser.feed(body)
            except Exception:
                parser.forms = []
            base_url = str(page.url) or page_url

            def _norm(u: str) -> str:
                return (u or "").split("#")[0].rstrip("/")

            matched = None
            for _f in parser.forms:
                _furl = (_urljoin(base_url, _f.get("action") or "")
                         if _f.get("action") else base_url)
                if _norm(_furl) == _norm(action_url):
                    matched = _f
                    break
            method = ((matched or {}).get("method") or "POST").upper()
            token_name = token_field or ""
            if not token_name and matched:
                token_name = self._token_field(matched.get("fields") or [])
            if not token_name:
                import re as _re
                m = _re.search(r'name=["\']([^"\']*(?:csrf|xsrf|_token)[^"\']*)["\']',
                               body, _re.IGNORECASE)
                token_name = m.group(1) if m else ""
            # 2) submit canary WITHOUT the token, foreign Origin, no Referer
            data = {canary_field: canary}
            if matched:
                for _fld in matched.get("fields") or []:
                    _fname = _fld.get("name") or ""
                    if not _fname or _fname in (canary_field, token_name) \
                            or CSRF_FIELD_RE.search(_fname):
                        continue
                    data[_fname] = _fld.get("value") or ""
            if method == "GET":
                resp = await client.get(action_url, params=data)
            else:
                resp = await client.post(action_url, data=data)
            # 3) read-back oracle
            readback = readback_url or page_url
            back = await client.get(readback)
            persisted = canary in (back.text or "")
            accepted = resp.status_code in range(200, 400)
        result = {"status": "candidate" if (accepted and persisted) else "negative",
                  "canary": canary, "token_field": token_name,
                  "method": method,
                  "accepted": accepted, "persisted": persisted,
                  "submit_status": resp.status_code,
                  "reason": ("CSRF confirmed: tokenless cross-origin submission "
                             "persisted (read-back verified)"
                             if accepted and persisted else
                             "no persisted read-back evidence of tokenless submission")}
        if result["status"] == "candidate":
            result["finding"] = self._promote(
                {"target": {"url": action_url, "method": method},
                 "reasons": [result["reason"]]}, "high", "high")
        self.db.add_history(self.program_id, "csrf_probe_run", "cli",
                            {"url": action_url, "status": result["status"]})
        self._audit().write("csrf_probe_run", program_id=self.program_id,
                            url=action_url, status=result["status"])
        return result
