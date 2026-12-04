"""Web application, JavaScript, and API intelligence collectors.

Real async collection with scope enforcement. No fabricated data: failed fetches
are recorded as errors, not invented results.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from ...core.db import Database
from ...core.scope import ProgramScope

JS_ENDPOINT_RE = re.compile(r"""["'`]((?:https?:)?//[^"'`\s]+|/api/[^"'`\s]+)["'`]""")
SECRET_PATTERNS = {
    "aws_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "google_api": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "jwt": re.compile(r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+"),
    "firebase": re.compile(r"firebaseio\.com"),
    "generic_key": re.compile(r"""(?i)(api[_-]?key|secret|token)\s*[:=]\s*["']([^"']{12,})["']"""),
}
LIB_RE = re.compile(r"(jquery|react|angular|vue|bootstrap|lodash)[@/.-]?(\d+\.\d+\.\d+)?", re.IGNORECASE)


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

    async def crawl(self, seed: str) -> CrawlResult:
        from ..crawl import CrawlEngine
        engine = CrawlEngine(
            db=self.db, program_id=self.program_id, scope=self.scope,
            cfg={"crawl_max_pages": self.max_pages,
                 "crawl_concurrency": self.concurrency},
            transport=self.transport)
        out = await engine.crawl(seed, max_pages=self.max_pages)
        return CrawlResult(pages=out["pages"], endpoints=out["params"],
                           js_files=out["js_files"])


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