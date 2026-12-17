from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..infra import EgressGuard

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), 0.99),
    ("aws_secret", re.compile(
        r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), 0.95),
    ("google_api", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), 0.99),
    ("firebase", re.compile(
        r"(?i)(?:firebaseio\.com|firebaseapp\.com|[a-z0-9-]+\.firebaseio\.com)"), 0.8),
    ("stripe", re.compile(r"sk_(?:live|test)_[0-9A-Za-z]{16,}"), 0.98),
    ("github", re.compile(r"gh[pousr]_[0-9A-Za-z]{36,}"), 0.95),
    ("slack", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), 0.9),
    ("twilio", re.compile(r"SK[0-9a-fA-F]{32}"), 0.85),
    ("jwt", re.compile(
        r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"), 0.95),
    ("generic_key", re.compile(
        r"(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*"
        r"[\"']([^\"']{12,})[\"']"), 0.7),
]

LIBRARY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("jquery", re.compile(r"(?i)jquery[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("react", re.compile(r"(?i)react[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("angular", re.compile(r"(?i)angular[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("vue", re.compile(r"(?i)vue[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("bootstrap", re.compile(r"(?i)bootstrap[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("lodash", re.compile(r"(?i)lodash[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("next", re.compile(r"(?i)next(?:\.js)?[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
    ("express", re.compile(r"(?i)express[\s/@.:-]*v?(\d+\.\d+(?:\.\d+)?)")),
]

ENDPOINT_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("GET", re.compile(r"\bfetch\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("GET", re.compile(r"\baxios\.get\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("POST", re.compile(r"\baxios\.post\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("PUT", re.compile(r"\baxios\.put\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("PATCH", re.compile(r"\baxios\.patch\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("DELETE", re.compile(r"\baxios\.delete\s*\(\s*[\"'`]([^\"'`]+)"), 0.95),
    ("GET", re.compile(r"\burl\s*:\s*[\"'`]([^\"'`]+)"), 0.65),
    ("GET", re.compile(r"[\"'`](/api/[^\"'`]+)[\"'`]"), 0.55),
    ("GET", re.compile(r"[\"'`](https?://[^\"'`]+)[\"'`]"), 0.45),
    ("GET", re.compile(r"[\"'`](/[A-Za-z0-9_\-./?=&%]+)[\"'`]"), 0.35),
    ("POST", re.compile(r"\bquery\s+[A-Za-z][A-Za-z0-9_]*"), 0.4),
]

SOURCE_MAP_RE = re.compile(r"(?i)//[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)")
JS_PATH_RE = re.compile(r"(?i)\.js(?:[?#]|$)")
STRING_RE = re.compile(r"[\"'`]([A-Za-z0-9+/=_\-]{20,})[\"'`]")


def _now() -> str:
    from datetime import datetime
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _line(body: str, position: int) -> int:
    return (body or "").count("\n", 0, max(0, position)) + 1


def _snippet(body: str, position: int) -> str:
    text = body or ""
    start = text.rfind("\n", 0, max(0, position)) + 1
    end = text.find("\n", position)
    if end < 0:
        end = len(text)
    return text[start:end][:500]


def redact_text(text: str, limit: int = 500) -> str:
    value = (text or "")[:limit]
    value = re.sub(r"AKIA[0-9A-Z]{16}", "<redacted>", value)
    value = re.sub(r"AIza[0-9A-Za-z\-_]{35}", "<redacted>", value)
    value = re.sub(r"sk_(?:live|test)_[0-9A-Za-z]{16,}", "<redacted>", value)
    value = re.sub(
        r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        "<redacted>", value)
    value = re.sub(r"(?i)(authorization\s*[:=]\s*)([^\s,;]+)",
                   r"\1<redacted>", value)
    value = re.sub(r"(?i)(cookie\s*[:=]\s*)([^\n]+)", r"\1<redacted>", value)
    value = re.sub(r"(?i)(api[_-]?key|secret|token|password)(\s*[:=]\s*)"
                   r"([\"']?)[^\"'\s,;]+", r"\1\2\3<redacted>", value)
    return value


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length)
                for count in counts.values())


def _params(url: str) -> list[str]:
    return sorted({key for key, _ in parse_qsl(urlsplit(url).query)})


def extract_endpoints(body: str, js_url: str = "") -> list[dict]:
    text = body or ""
    out: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    def add(method: str, raw: str, position: int, confidence: float) -> None:
        raw = (raw or "").strip()
        if not raw or raw.startswith(("data:", "javascript:")):
            return
        url = urljoin(js_url, raw) if js_url else raw
        if method == "POST" and raw.startswith("query "):
            url = urljoin(js_url, "/graphql") if js_url else "/graphql"
        params = _params(url)
        line = _line(text, position)
        key = (method, url, line)
        if key in seen:
            return
        seen.add(key)
        out.append({"method": method, "url": url, "params": params,
                    "line": line, "confidence": confidence,
                    "snippet": redact_text(_snippet(text, position))})

    for method, pattern, confidence in ENDPOINT_PATTERNS:
        for match in pattern.finditer(text):
            if method == "POST" and pattern.groups == 0:
                add(method, "/graphql", match.start(), confidence)
            else:
                add(method, match.group(1), match.start(1), confidence)

    open_re = re.compile(
        r"\.open\s*\(\s*[\"'`](GET|POST|PUT|PATCH|DELETE)[\"'`]\s*,\s*"
        r"[\"'`]([^\"'`]+)[\"'`]", re.IGNORECASE)
    for match in open_re.finditer(text):
        add(match.group(1).upper(), match.group(2), match.start(2), 0.9)
    return out


def extract_secrets(body: str, js_url: str = "") -> list[dict]:
    text = body or ""
    out: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    def add(kind: str, raw: str, position: int, confidence: float) -> None:
        if not raw:
            return
        digest = _sha(raw)
        line = _line(text, position)
        key = (kind, digest, line)
        if key in seen:
            return
        seen.add(key)
        out.append({
            "kind": kind, "value_hash": digest,
            "redacted_preview": "***",
            "entropy": round(entropy(raw), 4), "line": line,
            "confidence": confidence,
            "snippet": redact_text(_snippet(text, position)).replace(
                raw, "<redacted>"),
        })

    for kind, pattern, confidence in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(1) if match.groups() else match.group(0)
            add(kind, raw, match.start(1) if match.groups() else match.start(),
                confidence)

    for match in STRING_RE.finditer(text):
        raw = match.group(1)
        if "/" in raw or ":" in raw or raw.startswith("http"):
            continue
        if entropy(raw) >= 4.2:
            add("generic_high_entropy", raw, match.start(1), 0.55)
    return out


def extract_libraries(body: str, headers: dict | None = None) -> list[dict]:
    text = body or ""
    out: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for name, pattern in LIBRARY_PATTERNS:
        for match in pattern.finditer(text):
            version = match.group(1) if match.groups() else ""
            key = (name, version, "source")
            if key not in seen:
                seen.add(key)
                out.append({"name": name, "version": version,
                            "source": "source",
                            "snippet": redact_text(_snippet(text, match.start()))})
    for header in ("x-powered-by", "server"):
        value = (headers or {}).get(header, "")
        for name, pattern in LIBRARY_PATTERNS:
            m = pattern.search(value or "")
            if m:
                version = m.group(1) if m.groups() else ""
                key = (name, version, header)
                if key not in seen:
                    seen.add(key)
                    out.append({"name": name, "version": version,
                                "source": header, "snippet": value[:500]})
    return out


def parse_source_map(text: str) -> dict:
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return {"error": "invalid source map JSON"}
    sources = [str(s) for s in (data.get("sources") or [])]
    contents = data.get("sourcesContent") or []
    internal: list[str] = []
    for source in sources:
        host = urlsplit(source).hostname or ""
        if host and host not in ("localhost", "127.0.0.1") and "." in host:
            if host not in internal:
                internal.append(host)
    return {
        "version": data.get("version"),
        "file": data.get("file", ""),
        "source_root": data.get("sourceRoot", ""),
        "sources": sources[:500],
        "sources_content_count": len(contents),
        "internal_hosts": internal[:100],
        "names_count": len(data.get("names") or []),
    }


def source_map_url(body: str, headers: dict | None = None) -> str:
    hdr = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    value = (hdr.get("sourcemap") or hdr.get("source-map")
             or hdr.get("x-sourcemap") or "")
    if not value:
        match = SOURCE_MAP_RE.search(body or "")
        value = match.group(1) if match else ""
    return value.strip()


def extract_source_map_facts(text: str) -> dict:
    """Mine endpoints, secrets and parameters out of a source map's
    ``sourcesContent``.

    A source map embeds the original, un-minified module sources. Running the
    same extractors over each embedded source recovers endpoints and secrets
    that the minified bundle obfuscated. The raw content is never persisted;
    only the derived facts (already redacted) are returned.
    """
    try:
        data = json.loads(text or "{}")
    except (TypeError, ValueError):
        return {"endpoints": [], "secrets": [], "sources": 0}
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    endpoints: list[dict] = []
    secrets: list[dict] = []
    mined_sources = 0
    for index, content in enumerate(contents):
        if not isinstance(content, str) or not content:
            continue
        mined_sources += 1
        src = str(sources[index]) if index < len(sources) else f"sourcemap:{index}"
        mined_here = extract_endpoints(content, src)
        try:
            from .js_deep import extract_fetch_calls

            for call in extract_fetch_calls(content, src):
                call["source"] = "source_map"
                mined_here.append(call)
        except Exception:
            pass
        seen_here: dict[tuple[str, str], dict] = {}
        for endpoint in mined_here:
            endpoint.setdefault("source", "source_map")
            key = (str(endpoint.get("method", "GET")).upper(),
                   str(endpoint.get("url", "")))
            current = seen_here.get(key)
            if current is None:
                seen_here[key] = endpoint
            else:
                current["params"] = sorted(
                    {*current.get("params", []), *endpoint.get("params", [])})
        endpoints.extend(seen_here.values())
        for secret in extract_secrets(content, src):
            secret["source"] = "source_map"
            secrets.append(secret)
    return {"endpoints": endpoints, "secrets": secrets,
            "sources": mined_sources}


# Vendor verification endpoints for secret kinds that expose a stable,
# read-only "who am I" API. Only these exact hosts are ever contacted, and only
# when ``js_verify_secrets`` is explicitly enabled. The discovered value is sent
# solely to its own vendor over TLS; it is never written to disk or logged.
_SECRET_VERIFIERS: dict[str, tuple[str, str, str]] = {
    # kind: (method, url_template, auth_header_template)
    "stripe": ("GET", "https://api.stripe.com/v1/account",
               "Bearer {value}"),
    "google_api": ("GET",
                   "https://www.googleapis.com/discovery/v1/apis?key={value}",
                   ""),
    "github": ("GET", "https://api.github.com/user",
               "token {value}"),
    "slack": ("GET", "https://slack.com/api/auth.test",
              "Bearer {value}"),
}


def _jwt_unverified_claims(value: str) -> dict:
    """Decode a JWT's header/payload without verifying its signature.

    This is an offline expiry/issuer check only; it performs no network access
    and asserts nothing about the token's authenticity.
    """
    parts = value.split(".")
    if len(parts) != 3:
        return {}
    out: dict = {}
    for label, segment in (("header", parts[0]), ("payload", parts[1])):
        try:
            padded = segment + "=" * (-len(segment) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            decoded = json.loads(raw.decode("utf-8", "replace"))
            if isinstance(decoded, dict):
                out[label] = decoded
        except (ValueError, TypeError):
            continue
    return out


async def verify_secrets(body: str, cfg: dict | None = None) -> dict:
    """Verify a subset of discovered secrets against their own vendor API.

    Returns a mapping of ``value_hash`` -> verification result. The raw secret
    value is used in-memory for the request and is never returned, stored or
    logged. Disabled by default; enable with ``js_verify_secrets: true``.
    """
    cfg = cfg or {}
    if not bool(cfg.get("js_verify_secrets", False)):
        return {}
    timeout = float(cfg.get("secret_verify_timeout", 10.0))
    verify_ssl = bool(cfg.get("verify_ssl", True))
    user_agent = cfg.get("user_agent", USER_AGENT)
    results: dict[str, dict] = {}
    seen: set[str] = set()
    limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False,
                                 verify=verify_ssl, headers={"User-Agent": user_agent},
                                 limits=limits) as client:
        for kind, pattern, _confidence in SECRET_PATTERNS:
            verifier = _SECRET_VERIFIERS.get(kind)
            is_jwt = kind == "jwt"
            if verifier is None and not is_jwt:
                continue
            for match in pattern.finditer(body or ""):
                raw = match.group(1) if match.groups() else match.group(0)
                if not raw:
                    continue
                digest = _sha(raw)
                if digest in seen:
                    continue
                seen.add(digest)
                if is_jwt:
                    claims = _jwt_unverified_claims(raw)
                    payload = claims.get("payload") or {}
                    exp = payload.get("exp")
                    status = "unverifiable"
                    if exp:
                        status = "expired" if float(exp) < datetime.now(UTC).timestamp() else "active"
                    results[digest] = {"kind": kind, "status": status,
                                       "offline": True,
                                       "claims": {k: payload.get(k)
                                                  for k in ("iss", "sub", "aud", "exp")
                                                  if payload.get(k) is not None}}
                    continue
                if verifier is None:
                    continue
                method, url_template, auth_template = verifier
                url = url_template.format(value=raw)
                headers = {}
                if auth_template:
                    headers["Authorization"] = auth_template.format(value=raw)
                try:
                    resp = await client.request(method, url, headers=headers)
                    status = ("valid" if resp.status_code == 200
                              else "invalid" if resp.status_code in (401, 403)
                              else "error")
                    results[digest] = {"kind": kind, "status": status,
                                       "http_status": resp.status_code,
                                       "endpoint": url}
                except Exception as exc:
                    results[digest] = {"kind": kind, "status": "error",
                                       "error": str(exc)[:200], "endpoint": url}
    return results


def _verified_confidence(verify: dict, fallback: float) -> float:
    """Fold a verification outcome into a 0..1 confidence score."""
    status = str((verify or {}).get("status", "")).lower()
    return {"valid": 0.99, "active": 0.9, "invalid": 0.1,
            "expired": 0.2, "error": fallback}.get(status, fallback)


@dataclass
class JsAnalyzer:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None
    _client: httpx.AsyncClient | None = field(
        default=None, init=False, repr=False)

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> JsAnalyzer:
        raw = dict(cfg or {})
        settings = raw.get("settings")
        if isinstance(settings, dict):
            merged = dict(settings)
            merged.update({k: v for k, v in raw.items() if k != "settings"})
            raw = merged
        return cls(db=db, program_id=program_id, cfg=raw,
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _audit(self) -> AuditLog:
        return AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl"))

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
        if not host:
            raise ScopeError(f"invalid JS target: {url}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope JS target: {host}")
        return host

    def _egress_ok(self, host: str) -> bool:
        guard = EgressGuard(bool(self.cfg.get("egress_guard", True)),
                            bool(self.cfg.get("allow_private", False)))
        return bool(guard.check(host).get("ok", True))

    async def _fetch(self, client: httpx.AsyncClient, url: str,
                     max_bytes: int) -> dict:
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
                async with client.stream(
                        "GET", current,
                        headers={"User-Agent": self.cfg.get(
                            "user_agent", USER_AGENT)}) as resp:
                    chain.append(str(resp.url))
                    status = resp.status_code
                    headers = {str(k).lower(): str(v)
                               for k, v in resp.headers.items()}
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in resp.aiter_bytes():
                        if size >= max_bytes:
                            break
                        piece = chunk[:max_bytes - size]
                        chunks.append(piece)
                        size += len(piece)
                    body = b"".join(chunks).decode("utf-8", "replace")
                    if resp.is_redirect:
                        location = resp.headers.get("location")
                        if location:
                            current = urljoin(str(resp.url), location)
                            continue
                    return {"status": status, "headers": headers, "body": body,
                            "chain": chain, "final_url": str(resp.url),
                            "error": error}
            except Exception as exc:
                return {"status": 0, "headers": {}, "body": "",
                        "chain": chain or [current], "final_url": current,
                        "error": str(exc)}
        return {"status": status, "headers": headers, "body": body,
                "chain": chain, "final_url": current, "error": "redirect limit"}

    def _is_js(self, row: dict) -> bool:
        url = row.get("url", "")
        content_type = str(row.get("content_type") or "").lower()
        return bool(JS_PATH_RE.search(url) or "javascript" in content_type
                    or "ecmascript" in content_type)

    async def _store(self, row: dict, fetched: dict) -> dict:
        url = row["url"]
        body = fetched.get("body", "")
        headers = fetched.get("headers") or {}
        endpoints = extract_endpoints(body, url)
        secrets = extract_secrets(body, url)
        libraries = extract_libraries(body, headers)
        map_ref = source_map_url(body, headers)
        map_data: dict = {}
        map_body = ""
        if map_ref:
            map_url = urljoin(fetched.get("final_url") or url, map_ref)
            if self.cfg.get("js_follow_source_maps", True):
                assert self._client is not None
                mapped = await self._fetch(
                    self._client, map_url,
                    int(self.cfg.get("js_max_file_bytes", 2097152)))
                if mapped.get("body"):
                    map_body = mapped["body"]
                    map_data = parse_source_map(map_body)
                    map_data["map_url"] = map_url
                    mined = extract_source_map_facts(map_body)
                    for endpoint in mined["endpoints"]:
                        endpoint["line"] = 0
                        endpoints.append(endpoint)
                    secrets.extend(mined["secrets"])
                    map_data["mined_endpoints"] = len(mined["endpoints"])
                    map_data["mined_secrets"] = len(mined["secrets"])
                    map_data["mined_sources"] = mined["sources"]
                else:
                    map_data = {"map_url": map_url,
                                "error": mapped.get("error", "source map fetch failed")}
            else:
                map_data = {"map_url": map_url, "skipped": True}
        verification: dict = {}
        if self.cfg.get("js_verify_secrets", False):
            verification.update(await verify_secrets(body, self.cfg))
            if map_body:
                verification.update(await verify_secrets(map_body, self.cfg))
        from .js_deep import deep_facts, merge_endpoints

        deep = deep_facts(body, url, headers)
        endpoints = merge_endpoints(endpoints, deep["endpoints"])
        encrypted = ""
        if self.cfg.get("js_encrypted_blob"):
            try:
                from ...core.crypto_store import encrypt_text
                encrypted = encrypt_text(body)
            except Exception as exc:
                map_data.setdefault("errors", []).append(
                    f"encrypted blob unavailable: {exc}")
        file_id = self.db.upsert_js_file(
            self.program_id, url, _sha(body), len(body),
            source_map=map_ref, url_id=row.get("id"),
            source_map_url=map_ref, source_map_data=map_data,
            body_encrypted=encrypted, parsed_at=_now(),
            endpoints=endpoints, secrets=secrets, libraries=libraries)
        self.db.clear_js_file_facts(self.program_id, file_id)
        for endpoint in endpoints:
            self.db.record_js_endpoint(
                self.program_id, file_id, endpoint["method"], endpoint["url"],
                endpoint["params"], endpoint["line"], endpoint["confidence"],
                {"js_file": url, "line": endpoint["line"],
                 "rule_id": "endpoint", "snippet": endpoint["snippet"]})
        for secret in secrets:
            verify = verification.get(secret["value_hash"])
            confidence = secret["confidence"]
            if verify:
                secret["verification"] = verify
                confidence = _verified_confidence(verify, confidence)
            self.db.record_js_secret(
                self.program_id, file_id, secret["kind"], secret["value_hash"],
                secret["redacted_preview"], secret["entropy"], secret["line"],
                confidence,
                {"js_file": url, "line": secret["line"],
                 "rule_id": secret["kind"], "snippet": secret["snippet"],
                 "verification": verify})
        for library in libraries:
            self.db.record_js_library(
                self.program_id, file_id, library["name"], library["version"],
                library["source"],
                {"js_file": url, "rule_id": "library",
                 "snippet": library["snippet"]})
        for dom in deep["dom_findings"]:
            self.db.record_js_dom_finding(
                self.program_id, file_id, dom["type"], dom["name"],
                dom["vector"], dom["line"], dom["evidence"])
        return {"file_id": file_id, "url": url, "sha256": _sha(body),
                "size": len(body), "endpoints": len(endpoints),
                "secrets": len(secrets), "libraries": len(libraries),
                "dom_findings": len(deep["dom_findings"]),
                "dom_flows": len(deep["dom_flows"]),
                "source_map": map_ref, "error": fetched.get("error", "")}

    async def collect_job(self, job_id: int, limit: int = 500) -> dict:
        rows = [r for r in self.db.list_crawl_urls(
            self.program_id, job_id, limit=limit) if self._is_js(r)]
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=20)
        totals = {"files": 0, "endpoints": 0, "secrets": 0, "libraries": 0,
                  "dom_findings": 0}
        async with httpx.AsyncClient(
                timeout=float(self.cfg.get("http_timeout", 20.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self.cfg.get("verify_ssl", True)),
                headers={"User-Agent": self.cfg.get(
                    "user_agent", USER_AGENT)},
                limits=limits) as client:
            self._client = client
            for row in rows:
                fetched = await self._fetch(
                    client, row["url"],
                    int(self.cfg.get("js_max_file_bytes", 2097152)))
                if not fetched.get("body") and fetched.get("error"):
                    self._audit().write(
                        "js_collect_error", program_id=self.program_id,
                        url=row["url"], error=str(fetched["error"])[:500])
                    continue
                out = await self._store(row, fetched)
                totals["files"] += 1
                totals["endpoints"] += out["endpoints"]
                totals["secrets"] += out["secrets"]
                totals["libraries"] += out["libraries"]
                totals["dom_findings"] += out.get("dom_findings", 0)
                if out["error"]:
                    self._audit().write(
                        "js_collect_error", program_id=self.program_id,
                        url=row["url"], error=str(out["error"])[:500])
        return {"job_id": job_id, **totals}

    async def analyze(self, job_id: int | None = None,
                      limit: int = 500) -> dict:
        files = self.db.list_js_files(self.program_id, limit=limit)
        if job_id is not None:
            files = [f for f in files if f.get("url_id") in {
                r["id"] for r in self.db.list_crawl_urls(
                    self.program_id, job_id, limit=limit)}]
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=20)
        totals = {"files": 0, "endpoints": 0, "secrets": 0, "libraries": 0,
                  "dom_findings": 0}
        async with httpx.AsyncClient(
                timeout=float(self.cfg.get("http_timeout", 20.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self.cfg.get("verify_ssl", True)),
                headers={"User-Agent": self.cfg.get(
                    "user_agent", USER_AGENT)},
                limits=limits) as client:
            self._client = client
            for file in files:
                fetched = await self._fetch(
                    client, file["url"],
                    int(self.cfg.get("js_max_file_bytes", 2097152)))
                if not fetched.get("body") and fetched.get("error"):
                    self._audit().write(
                        "js_analyze_error", program_id=self.program_id,
                        url=file["url"], error=str(fetched["error"])[:500])
                    continue
                out = await self._store(
                    {"id": file.get("url_id"), "url": file["url"]}, fetched)
                totals["files"] += 1
                totals["endpoints"] += out["endpoints"]
                totals["secrets"] += out["secrets"]
                totals["libraries"] += out["libraries"]
                totals["dom_findings"] += out.get("dom_findings", 0)
        return {"job_id": job_id, **totals}

    def secrets(self, limit: int = 1000) -> list[dict]:
        return self.db.list_js_secrets(self.program_id, limit=limit)

    def run(self, job_id: int) -> dict:
        return asyncio.run(self.collect_job(job_id))