from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..infra import EgressGuard

SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
WEAK_CSP = ("unsafe-inline", "unsafe-eval", "*", "data:")
SENSITIVE_PATH = re.compile(
    r"(?i)/(login|signin|sign-in|admin|api|token|account|user|profile|auth)(/|$|\?)")
STACK_TRACE = re.compile(
    r"(?i)(stack trace|traceback \(most recent call last\)|exception in thread|"
    r"at [a-z0-9_.$]+\([a-z0-9_.$]+\.java:\d+\)|file \".*\", line \d+)")
FRAMEWORK_ERROR = re.compile(
    r"(?i)(fatal error|parse error|syntax error|undefined index|undefined variable|"
    r"call to undefined function|mysql_fetch|pg_query|sqlstate|werkzeug|debugger)")
DEBUG_PARAM = re.compile(
    r"(?i)([?&](debug|test|dev|internal|admin)=1\b|stack\s*[:=]|trace\s*[:=])")
VERSION_BANNER = re.compile(
    r"(?i)(nginx/[\d.]+|apache/[\d.]+|php/[\d.]+|openssl/[\d.]+|"
    r"microsoft-iis/[\d.]+|express/[\d.]+|nextjs/[\d.]+)")
SECRET_QUERY = re.compile(
    r"(?i)([?&](token|key|secret|password|passwd|auth|session)=)[^&\s]+")


def _now() -> str:
    from datetime import datetime
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _lower_headers(headers: dict | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if isinstance(value, (list, tuple)):
            value = "\n".join(str(v) for v in value)
        out[str(key).lower()] = str(value)
    return out


def redact_headers(headers: dict | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in _lower_headers(headers).items():
        if key in SENSITIVE_HEADERS:
            out[key] = f"sha256:{_sha(value)}"
        else:
            out[key] = value[:2000]
    return out


def redact_url(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return url
    query = SECRET_QUERY.sub(r"\1<redacted>", "?" + parts.query)[1:]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def redact_text(text: str, limit: int = 4000) -> str:
    value = (text or "")[:limit]
    value = re.sub(r"(?i)(authorization\s*[:=]\s*)([^\s,;]+)", r"\1<redacted>", value)
    value = re.sub(r"(?i)(cookie\s*[:=]\s*)([^\n]+)", r"\1<redacted>", value)
    value = SECRET_QUERY.sub(r"\1<redacted>", value)
    return value


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def _header(headers: dict[str, str], name: str) -> str:
    return headers.get(name.lower(), "")


def _cookie_pairs(value: str) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for line in (value or "").splitlines():
        first = line.split(";", 1)[0].strip()
        if not first or "=" not in first:
            continue
        name, _, val = first.partition("=")
        attrs: dict[str, str] = {}
        for part in line.split(";")[1:]:
            if "=" in part:
                k, _, v = part.partition("=")
                attrs[k.strip().lower()] = v.strip()
            elif part.strip():
                attrs[part.strip().lower()] = ""
        cookies.append({"name": name.strip(), "value": val.strip(),
                        "attrs": attrs, "raw": line.strip()})
    return cookies


def _observation(kind: str, key: str, value: str, severity: str,
                 rule_id: str, evidence: dict) -> dict:
    return {"kind": kind, "key": key[:200], "value": value[:4000],
            "severity": severity, "rule_id": rule_id, "evidence": evidence}


def evaluate_rules(url: str, status: int, headers: dict | None,
                   body: str = "", request_headers: dict | None = None,
                   redirect_chain: list[str] | None = None,
                   final_url: str | None = None) -> list[dict]:
    hdr = _lower_headers(headers)
    req = _lower_headers(request_headers)
    chain = list(redirect_chain or [])
    final = final_url or url
    body_hash = _sha(body or "")
    evidence = {
        "request": {"method": "GET", "url": redact_url(url),
                    "headers": redact_headers(req)},
        "response": {"status": int(status or 0),
                     "headers": redact_headers(hdr)},
        "body_sha256": body_hash,
        "body_excerpt": redact_text(body or "", 2000),
        "redirect_chain": [redact_url(u) for u in chain],
        "screenshot": None,
    }
    out: list[dict] = []

    csp = _header(hdr, "content-security-policy")
    if not csp:
        out.append(_observation("header", "content-security-policy", "missing",
                                "medium", "csp.missing", evidence))
    elif any(token in csp.lower() for token in WEAK_CSP):
        out.append(_observation("header", "content-security-policy", csp[:500],
                                "medium", "csp.weak", evidence))

    if urlsplit(url).scheme.lower() == "https":
        hsts = _header(hdr, "strict-transport-security")
        if not hsts:
            out.append(_observation("header", "strict-transport-security", "missing",
                                    "medium", "hsts.missing", evidence))
        else:
            match = re.search(r"(?i)max-age\s*=\s*(\d+)", hsts)
            max_age = int(match.group(1)) if match else 0
            if max_age < 15552000 or "includesubdomains" not in hsts.lower():
                out.append(_observation("header", "strict-transport-security", hsts[:500],
                                        "low", "hsts.weak", evidence))

    xfo = _header(hdr, "x-frame-options")
    if not xfo:
        out.append(_observation("header", "x-frame-options", "missing",
                                "medium", "xfo.missing", evidence))
    elif xfo.strip().lower() not in ("deny", "sameorigin"):
        out.append(_observation("header", "x-frame-options", xfo[:500],
                                "low", "xfo.weak", evidence))

    referrer = _header(hdr, "referrer-policy")
    if not referrer:
        out.append(_observation("header", "referrer-policy", "missing",
                                "low", "referrer.missing", evidence))
    elif "unsafe-url" in referrer.lower() or not referrer.strip():
        out.append(_observation("header", "referrer-policy", referrer[:500],
                                "low", "referrer.weak", evidence))

    if not _header(hdr, "permissions-policy"):
        out.append(_observation("header", "permissions-policy", "missing",
                                "low", "permissions.missing", evidence))

    acao = _header(hdr, "access-control-allow-origin").strip()
    acac = _header(hdr, "access-control-allow-credentials").strip().lower()
    origin = req.get("origin", "")
    if acao == "*":
        out.append(_observation("cors", "access-control-allow-origin", "*",
                                "high", "cors.wildcard", evidence))
    elif origin and acao and acac == "true" and acao == origin:
        out.append(_observation("cors", "access-control-allow-origin", acao[:500],
                                "high", "cors.credential-reflection", evidence))

    set_cookie = _header(hdr, "set-cookie")
    for cookie in _cookie_pairs(set_cookie):
        attrs = cookie["attrs"]
        name = cookie["name"]
        if "secure" not in attrs:
            out.append(_observation("cookie", name, "missing Secure", "medium",
                                    "cookie.secure", evidence))
        if "httponly" not in attrs:
            out.append(_observation("cookie", name, "missing HttpOnly", "medium",
                                    "cookie.httponly", evidence))
        samesite = attrs.get("samesite", "")
        if not samesite:
            out.append(_observation("cookie", name, "missing SameSite", "low",
                                    "cookie.samesite", evidence))
        elif samesite.lower() == "none" and "secure" not in attrs:
            out.append(_observation("cookie", name, "SameSite=None without Secure",
                                    "high", "cookie.samesite-none", evidence))

    if SENSITIVE_PATH.search(urlsplit(url).path or "/"):
        cache = _header(hdr, "cache-control").lower()
        if "no-store" not in cache:
            out.append(_observation("cache", "cache-control", cache or "missing",
                                    "medium", "cache.sensitive", evidence))

    if STACK_TRACE.search(body or ""):
        out.append(_observation("error", "body", "stack trace", "high",
                                "error.stack-trace", evidence))
    if FRAMEWORK_ERROR.search(body or ""):
        out.append(_observation("error", "body", "framework error", "high",
                                "error.framework", evidence))
    if DEBUG_PARAM.search(url) or DEBUG_PARAM.search(body or ""):
        out.append(_observation("error", "url/body", "debug parameter", "high",
                                "error.debug-param", evidence))
    banner = _header(hdr, "server") or _header(hdr, "x-powered-by")
    if banner and VERSION_BANNER.search(banner):
        out.append(_observation("error", "server", banner[:500], "low",
                                "error.version-banner", evidence))

    if len(chain) > 1:
        first = _host(chain[0])
        last = _host(final)
        if last and last != first:
            out.append(_observation("redirect", "chain", " -> ".join(chain),
                                    "high", "redirect.external", evidence))
    if "login" in final.lower() or "signin" in final.lower():
        if status in (200, 302, 401, 403):
            out.append(_observation("redirect", "final", final, "medium",
                                    "redirect.auth", evidence))

    return out


@dataclass
class HttpAnalysisEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> HttpAnalysisEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _audit(self) -> AuditLog:
        return AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl"))

    def _guard(self, url: str) -> str:
        host = _host(url)
        if not host:
            raise ScopeError(f"invalid HTTP target: {url}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope HTTP target: {host}")
        return host

    def _egress_ok(self, host: str) -> bool:
        guard = EgressGuard(bool(self.cfg.get("egress_guard", True)),
                            bool(self.cfg.get("allow_private", False)))
        check = guard.check(host)
        return bool(check.get("ok", True))

    async def _fetch(self, client: httpx.AsyncClient, url: str) -> dict:
        current = url
        chain: list[str] = []
        status = 0
        headers: dict[str, str] = {}
        body = ""
        error = ""
        for _ in range(6):
            try:
                host = self._guard(current)
            except ScopeError as exc:
                chain.append(current)
                return {"status": status, "headers": headers, "body": body,
                        "chain": chain, "final_url": current, "error": str(exc)}
            if not self._egress_ok(host):
                chain.append(current)
                return {"status": status, "headers": headers, "body": body,
                        "chain": chain, "final_url": current,
                        "error": f"egress guard blocked {host}"}
            try:
                resp = await client.get(current, headers={"User-Agent": self.cfg.get(
                    "user_agent", USER_AGENT)})
            except Exception as exc:
                return {"status": 0, "headers": {}, "body": "",
                        "chain": chain or [current], "final_url": current,
                        "error": str(exc)}
            chain.append(str(resp.url))
            status = resp.status_code
            headers = dict(resp.headers)
            body = resp.text[:int(self.cfg.get("http_max_body", 65536))]
            if resp.is_redirect:
                location = resp.headers.get("location")
                if location:
                    current = urljoin(str(resp.url), location)
                    continue
            return {"status": status, "headers": headers, "body": body,
                    "chain": chain, "final_url": str(resp.url), "error": error}
        return {"status": status, "headers": headers, "body": body,
                "chain": chain, "final_url": current, "error": "redirect limit"}

    def _baseline_from_row(self, row: dict, body: str = "",
                           headers: dict | None = None) -> int:
        hdr = headers if headers is not None else row.get("response_headers") or {}
        body_hash = row.get("body_sha256") or _sha(body)
        return self.db.record_http_baseline(
            self.program_id, int(row["id"]), int(row.get("status") or 0),
            _sha(json.dumps(_lower_headers(hdr), sort_keys=True)),
            body_hash, int(row.get("body_size") or len(body)))

    async def analyze_job(self, job_id: int, limit: int = 500,
                          create_baselines: bool = True) -> dict:
        rows = self.db.list_crawl_urls(self.program_id, job_id, limit=limit)
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=20)
        async with httpx.AsyncClient(
                timeout=float(self.cfg.get("http_timeout", 20.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self.cfg.get("verify_ssl", True)),
                headers={"User-Agent": self.cfg.get(
                    "user_agent", USER_AGENT)},
                limits=limits) as client:
            observations = 0
            baselines = 0
            for row in rows:
                fetched = await self._fetch(client, row["url"])
                body = fetched.get("body", "")
                headers = fetched.get("headers") or row.get("response_headers") or {}
                status = fetched.get("status") or int(row.get("status") or 0)
                request_headers = row.get("request_headers") or {}
                if not request_headers.get("Origin"):
                    request_headers = dict(request_headers)
                    request_headers["Origin"] = "https://recon.invalid"
                found = evaluate_rules(
                    row["url"], status, headers, body, request_headers,
                    fetched.get("chain") or [], fetched.get("final_url"))
                screenshot = None
                if self.cfg.get("http_screenshots"):
                    from ...reporting.screenshots import Screenshotter
                    screenshot = Screenshotter(
                        self.cfg.get("report_dir", "reports")).capture(
                            _host(row["url"]))
                full_capture = None
                if self.cfg.get("http_full_capture"):
                    from ...core.crypto_store import encrypt_text
                    full_capture = encrypt_text(json.dumps({
                        "request": {"method": row.get("method", "GET"),
                                    "url": row["url"],
                                    "headers": request_headers},
                        "response": {"status": status, "headers": headers},
                        "body": body,
                    }, default=str))
                for item in found:
                    item["evidence"]["screenshot"] = screenshot
                    if full_capture:
                        item["evidence"]["full_capture_encrypted"] = full_capture
                    self.db.record_http_observation(
                        self.program_id, int(row["id"]), item["kind"],
                        item["key"], item["value"], item["severity"],
                        item["rule_id"], item["evidence"])
                    observations += 1
                if create_baselines:
                    self._baseline_from_row(row, body, headers)
                    baselines += 1
                if fetched.get("error"):
                    self._audit().write(
                        "http_analyze_error", program_id=self.program_id,
                        url_id=row["id"], error=str(fetched["error"])[:500])
        return {"job_id": job_id, "urls": len(rows),
                "observations": observations, "baselines": baselines}

    def baseline(self, url_id: int, body: str = "",
                 headers: dict | None = None) -> int:
        row = self.db.get_crawl_url(self.program_id, url_id)
        if row is None:
            raise KeyError(url_id)
        return self._baseline_from_row(row, body, headers)

    def diff(self, baseline_id: int, job_id: int | None = None) -> dict:
        base = self.db.get_http_baseline(self.program_id, baseline_id)
        if base is None:
            raise KeyError(baseline_id)
        row = self.db.get_crawl_url(self.program_id, int(base["url_id"]))
        if row is None and job_id is not None:
            rows = self.db.list_crawl_urls(self.program_id, job_id, limit=1000)
            row = next((r for r in rows if r["url"] == base.get("url")), None)
        if row is None:
            current_id = self.db.record_http_baseline(
                self.program_id, int(base["url_id"]), int(base["status"]),
                base["headers_hash"], base["body_hash"],
                int(base["content_length"]))
        else:
            current_id = self._baseline_from_row(row)
        current = self.db.get_http_baseline(self.program_id, current_id) or {}
        changed = []
        for field_name in ("status", "headers_hash", "body_hash",
                           "content_length"):
            if base.get(field_name) != current.get(field_name):
                changed.append(field_name)
        diff_id = self.db.record_http_diff(
            self.program_id, baseline_id, current_id, changed)
        return {"id": diff_id, "baseline_id": baseline_id,
                "current_id": current_id, "changed_fields": changed}

    def run(self, job_id: int, limit: int = 500) -> dict:
        return asyncio.run(self.analyze_job(job_id, limit=limit))