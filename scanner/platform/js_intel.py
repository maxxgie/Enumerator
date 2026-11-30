from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urljoin, urlsplit

import httpx

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.scope import ProgramScope, ScopeError
from .security import EgressGuard

SECRET_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), 0.99),
    ("aws_secret", re.compile(
        r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), 0.95),
    ("google_api", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), 0.99),
    ("firebase", re.compile(
        r"(?i)(?:firebaseio\.com|firebaseapp\.com|[a-z0-9-]+\.firebaseio\.com)"), 0.8),
    ("stripe", re.compile(r"sk_(?:live|test)_[0-9A-Za-z]{16,}"), 0.98),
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
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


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
        if not raw or raw.startswith("data:") or raw.startswith("javascript:"):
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
        r"[\"'`]([^\"'`]+)[\"'`]", re.I)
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
            "redacted_preview": raw[:4] + "***",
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
            match = pattern.search(value or "")
            if match:
                version = match.group(1) if match.groups() else ""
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
                    ) -> "JsAnalyzer":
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
                            "user_agent", "takeover-scanner/0.5")}) as resp:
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
            except Exception as exc:  # noqa: BLE001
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
        if map_ref:
            map_url = urljoin(fetched.get("final_url") or url, map_ref)
            if self.cfg.get("js_follow_source_maps", True):
                mapped = await self._fetch(
                    self._client, map_url,
                    int(self.cfg.get("js_max_file_bytes", 2097152)))
                if mapped.get("body"):
                    map_data = parse_source_map(mapped["body"])
                    map_data["map_url"] = map_url
                else:
                    map_data = {"map_url": map_url,
                                "error": mapped.get("error", "source map fetch failed")}
            else:
                map_data = {"map_url": map_url, "skipped": True}
        encrypted = ""
        if self.cfg.get("js_encrypted_blob"):
            try:
                from ..core.crypto_store import encrypt_text
                encrypted = encrypt_text(body)
            except Exception as exc:  # noqa: BLE001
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
            self.db.record_js_secret(
                self.program_id, file_id, secret["kind"], secret["value_hash"],
                secret["redacted_preview"], secret["entropy"], secret["line"],
                secret["confidence"],
                {"js_file": url, "line": secret["line"],
                 "rule_id": secret["kind"], "snippet": secret["snippet"]})
        for library in libraries:
            self.db.record_js_library(
                self.program_id, file_id, library["name"], library["version"],
                library["source"],
                {"js_file": url, "rule_id": "library",
                 "snippet": library["snippet"]})
        return {"file_id": file_id, "url": url, "sha256": _sha(body),
                "size": len(body), "endpoints": len(endpoints),
                "secrets": len(secrets), "libraries": len(libraries),
                "source_map": map_ref, "error": fetched.get("error", "")}

    async def collect_job(self, job_id: int, limit: int = 500) -> dict:
        rows = [r for r in self.db.list_crawl_urls(
            self.program_id, job_id, limit=limit) if self._is_js(r)]
        limits = httpx.Limits(max_connections=20, max_keepalive_connections=20)
        totals = {"files": 0, "endpoints": 0, "secrets": 0, "libraries": 0}
        async with httpx.AsyncClient(
                timeout=float(self.cfg.get("http_timeout", 20.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self.cfg.get("verify_ssl", True)),
                headers={"User-Agent": self.cfg.get(
                    "user_agent", "takeover-scanner/0.5")},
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
        totals = {"files": 0, "endpoints": 0, "secrets": 0, "libraries": 0}
        async with httpx.AsyncClient(
                timeout=float(self.cfg.get("http_timeout", 20.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self.cfg.get("verify_ssl", True)),
                headers={"User-Agent": self.cfg.get(
                    "user_agent", "takeover-scanner/0.5")},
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
        return {"job_id": job_id, **totals}

    def secrets(self, limit: int = 1000) -> list[dict]:
        return self.db.list_js_secrets(self.program_id, limit=limit)

    def run(self, job_id: int) -> dict:
        return asyncio.run(self.collect_job(job_id))