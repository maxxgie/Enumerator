"""Web application, JavaScript, and API intelligence collectors.

Real async collection with scope enforcement. No fabricated data: failed fetches
are recorded as errors, not invented results.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, parse_qs

import httpx

from ..core.db import Database
from ..core.scope import ProgramScope

JS_ENDPOINT_RE = re.compile(r"""["'`]((?:https?:)?//[^"'`\s]+|/api/[^"'`\s]+)["'`]""")
SECRET_PATTERNS = {
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    "firebase": re.compile(r"firebaseio\.com"),
    "generic_key": re.compile(r"""(?i)(api[_-]?key|secret|token)\s*[:=]\s*["']([^"']{12,})["']"""),
}
LIB_RE = re.compile(r"(jquery|react|angular|vue|bootstrap|lodash)[@/.-]?(\d+\.\d+\.\d+)?", re.I)


@dataclass
class CrawlResult:
    pages: int
    endpoints: int
    js_files: int


class WebCrawler:
    def __init__(self, db: Database, program_id: int, scope: ProgramScope,
                 max_pages: int = 100, concurrency: int = 10,
                 transport: httpx.AsyncBaseTransport | None = None):
        self.db = db
        self.program_id = program_id
        self.scope = scope
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.transport = transport

    def _in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        return not self.scope.rules or self.scope.is_in_scope(host)

    async def crawl(self, seed: str) -> CrawlResult:
        seen: set[str] = set()
        queue = [seed]
        pages = endpoints = js_files = 0
        sem = asyncio.Semaphore(self.concurrency)
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=True,
                                     headers={"User-Agent": "takeover-scanner/0.5"},
                                     transport=self.transport) as client:
            while queue and pages < self.max_pages:
                url = queue.pop(0)
                if url in seen or not self._in_scope(url):
                    continue
                seen.add(url)
                async with sem:
                    try:
                        r = await client.get(url)
                    except Exception as exc:  # noqa: BLE001
                        self.db.record_intel(self.program_id, url, "web_error",
                                             "crawl", 10, {"error": str(exc)})
                        continue
                pages += 1
                params = parse_qs(urlparse(url).query)
                forms = re.findall(r"<form[^>]*>", r.text, re.I)
                self.db.add_web_url(self.program_id, url, "GET", r.status_code,
                                    r.headers.get("content-type", ""), len(seen),
                                    params, forms, dict(r.headers),
                                    hashlib.sha256(r.text.encode("utf-8", "ignore")).hexdigest())
                endpoints += len(params)
                for href in re.findall(r"""href=["']([^"']+)["']""", r.text, re.I):
                    nxt = urljoin(url, href)
                    if self._in_scope(nxt) and nxt not in seen:
                        queue.append(nxt)
                for src in re.findall(r"""src=["']([^"']+\.js[^"']*)["']""", r.text, re.I):
                    js_url = urljoin(url, src)
                    if self._in_scope(js_url):
                        js_files += await self._collect_js(client, js_url)
        return CrawlResult(pages=pages, endpoints=endpoints, js_files=js_files)

    async def _collect_js(self, client: httpx.AsyncClient, url: str) -> int:
        try:
            r = await client.get(url)
        except Exception:  # noqa: BLE001
            return 0
        body = r.text
        endpoints = sorted(set(JS_ENDPOINT_RE.findall(body)))[:200]
        secrets = []
        for kind, pat in SECRET_PATTERNS.items():
            m = pat.search(body)
            if m:
                raw = m.group(0)
                secrets.append({"kind": kind, "hash": hashlib.sha256(raw.encode()).hexdigest(),
                                "preview": raw[:6] + "***"})
        libs = sorted({f"{m.group(1)}@{m.group(2)}" if m.group(2) else m.group(1)
                       for m in LIB_RE.finditer(body)})
        self.db.add_js_file(self.program_id, url, hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
                            len(body), "", endpoints, secrets, libs)
        return 1


class APIDiscovery:
    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def discover(self) -> dict:
        urls = self.db.list_web_urls(self.program_id)
        count = 0
        for u in urls:
            path = urlparse(u["url"]).path
            if any(x in path.lower() for x in ("/api", "/graphql", "/v1", "/v2", "/swagger")):
                self.db.add_api_endpoint(self.program_id, u["method"], path,
                                         u["params"], "unknown", [], "crawl")
                count += 1
        for js in self.db.list_js_files(self.program_id):
            for ep in js["endpoints"]:
                if ep.startswith("/"):
                    self.db.add_api_endpoint(self.program_id, "GET", ep, [], "unknown", [], "js")
                    count += 1
        return {"endpoints": count}

    def import_openapi(self, spec: dict) -> int:
        paths = spec.get("paths", {}) or {}
        for path, ops in paths.items():
            for method, op in (ops or {}).items():
                if method.lower() not in ("get", "post", "put", "patch", "delete"):
                    continue
                params = [p.get("name") for p in (op.get("parameters") or [])]
                self.db.add_api_endpoint(self.program_id, method.upper(), path,
                                         params, "bearer" if spec.get("components", {})
                                         .get("securitySchemes") else "unknown", [], "openapi")
        return len(paths)