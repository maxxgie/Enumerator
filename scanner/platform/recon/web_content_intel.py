"""Web content intelligence.

Collects robots.txt rules, sitemap URLs, favicon fingerprints, technology
stack facts, and HTTP parameters. Collection is scope-gated and source
attributed; failed fetches are recorded as errors rather than invented data.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse
from xml.etree import ElementTree

import httpx

from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..intel.intelligence import detect_technologies

AUTH_HINTS = (
    "token", "auth", "session", "jwt", "api_key", "apikey",
    "secret", "password", "passwd", "credential", "csrf", "xsrf",
)
FILE_HINTS = (
    "file", "filename", "filepath", "path", "upload", "attachment",
    "download", "document", "doc", "image", "asset",
)
REDIRECT_HINTS = (
    "redirect", "redirect_uri", "url", "uri", "next", "return",
    "returnurl", "return_url", "callback", "target", "dest",
    "destination", "continue",
)
ID_HINTS = (
    "id", "uuid", "guid", "account", "user_id", "userid", "pid",
    "oid", "object_id", "entity_id",
)
SEARCH_HINTS = ("q", "query", "search", "keyword", "term", "s", "page")

CMS_SIGNATURES = {
    "WordPress": (r"wp-content", r"wp-includes", r"wordpress"),
    "Drupal": (r"drupal", r"sites/default/files"),
    "Joomla": (r"joomla", r"/media/system/js/"),
    "Shopify": (r"shopify", r"cdn.shopify.com"),
    "Wix": (r"wix.com", r"static.parastorage.com"),
    "Squarespace": (r"squarespace", r"static1.squarespace.com"),
    "Ghost": (r"ghost", r"/ghost/api/"),
    "Magento": (r"magento", r"mage/"),
    "Sitecore": (r"sitecore",),
    "Contentful": (r"contentful", r"ctfassets.net"),
    "Strapi": (r"strapi",),
}
JS_FRAMEWORK_NAMES = {
    "React", "Angular", "Vue", "jQuery", "Bootstrap", "Svelte",
    "Next.js", "Nuxt", "Gatsby", "Ember", "Backbone", "Alpine.js",
}
FRAMEWORK_NAMES = {
    "Django", "Laravel", "Spring", "ASP.NET", "Node.js", "PHP",
    "Ruby on Rails", "Express", "Flask", "FastAPI", "Symfony",
}
SERVER_NAMES = {"Nginx", "Apache", "IIS", "Caddy", "LiteSpeed", "Tomcat"}
SENSITIVE_PATH_RE = re.compile(
    r"(?i)(admin|backup|backups|config|configuration|private|internal|"
    r"secret|secrets|server|logs?|debug|test|dev|staging|phpmyadmin|"
    r"wp-admin|\.git|\.env|\.ssh|api|graphql|console|manage)"
)
FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.IGNORECASE | re.DOTALL)
INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
HREF_RE = re.compile(r"""<a\b[^>]*href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
ATTR_RE = re.compile(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*["']([^"']*)["']""")
API_PATH_MARKERS = ("/api", "/graphql", "/v1", "/v2", "/swagger")


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _is_api_path(path: str) -> bool:
    lowered = (path or "").lower()
    return any(marker in lowered for marker in API_PATH_MARKERS)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _host(target: str) -> str:
    raw = target if "://" in target else f"https://{target}"
    return (urlparse(raw).hostname or target).strip().lower().rstrip(".")


def _base_url(target: str) -> str:
    if "://" in target:
        parsed = urlparse(target)
        return f"{parsed.scheme}://{parsed.netloc}/"
    return f"https://{_host(target)}/"


def _is_hidden_path(path: str) -> bool:
    return any(part.startswith(".") for part in path.split("/") if part)


def _classify_parameter(name: str) -> str:
    lowered = (name or "").lower()
    if lowered == "key" or any(hint in lowered for hint in AUTH_HINTS):
        return "auth"
    if any(hint in lowered for hint in FILE_HINTS):
        return "file"
    if any(hint in lowered for hint in REDIRECT_HINTS):
        return "redirect"
    if lowered in ID_HINTS or lowered.endswith("_id"):
        return "id"
    if lowered in SEARCH_HINTS:
        return "search"
    return "other"


def _category_for_tech(name: str, category: str) -> str:
    if name in CMS_SIGNATURES:
        return "cms"
    if name in JS_FRAMEWORK_NAMES:
        return "javascript_framework"
    if name in FRAMEWORK_NAMES:
        return "framework"
    if name in SERVER_NAMES or category == "server":
        return "server"
    if category in ("frontend", "backend"):
        return "framework"
    return "other"


@dataclass
class WebContentIntelligenceEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> WebContentIntelligenceEngine:
        rules = db.list_scope_rules(program_id)
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(rules), transport=transport)

    def _guard(self, target: str) -> str:
        host = _host(target)
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope web intelligence target: {host}")
        return host

    def _in_scope_url(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        return not self.scope.rules or self.scope.is_in_scope(host)

    async def _get(self, client: httpx.AsyncClient, url: str):
        try:
            return await client.get(url)
        except Exception as exc:
            self.db.record_intel(self.program_id, url, "web_error",
                                 "web-intel", 10, {"error": str(exc)})
            return None

    async def collect(self, target: str) -> dict:
        host = self._guard(target)
        if not self.cfg.get("web_intel_enabled", True):
            return {"target": host, "skipped": True,
                    "reason": "web intelligence disabled"}
        base = _base_url(target)
        timeout = float(self.cfg.get("web_intel_timeout", 10.0))
        max_sitemap = int(self.cfg.get("web_intel_max_sitemap_urls", 500))
        headers = {"User-Agent": USER_AGENT}
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True,
                                     headers=headers,
                                     transport=self.transport) as client:
            robots_count = await self._collect_robots(client, host, base)
            sitemap_count = await self._collect_sitemaps(
                client, host, base, max_sitemap)
            page = await self._get(client, base)
            tech_count = 0
            parameter_count = 0
            if page is not None:
                tech_count = self._collect_technologies(host, page)
                parameter_count = self._collect_page_parameters(host, base, page)
            favicon_count = await self._collect_favicon(client, host, base)
            if page is not None:
                parameter_count += self._collect_sitemap_parameters(
                    host, max_sitemap)
        self.db.record_intel(self.program_id, host, "web_content", "web-intel",
                             80, {"robots": robots_count,
                                  "sitemap": sitemap_count,
                                  "technologies": tech_count,
                                  "parameters": parameter_count,
                                  "favicons": favicon_count})
        self.db.add_timeline(self.program_id, host, "web_intelligence_collected",
                             source="web-intel")
        return {"target": host, "robots": robots_count,
                "sitemap": sitemap_count, "technologies": tech_count,
                "parameters": parameter_count, "favicons": favicon_count}

    async def _collect_robots(self, client: httpx.AsyncClient, host: str,
                              base: str) -> int:
        response = await self._get(client, urljoin(base, "robots.txt"))
        if response is None or response.status_code != 200:
            return 0
        count = 0
        for raw in response.text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            field, value = line.split(":", 1)
            field = field.strip().lower()
            value = value.strip()
            if field not in ("allow", "disallow") or not value:
                continue
            path = value if value.startswith("/") else "/" + value
            description = []
            if _is_hidden_path(path):
                description.append("hidden directory")
            if SENSITIVE_PATH_RE.search(path):
                description.append("sensitive location")
            self.db.record_robots_entry(
                self.program_id, host, path, field,
                ", ".join(description), "robots")
            count += 1
        return count

    async def _collect_sitemaps(self, client: httpx.AsyncClient, host: str,
                                base: str, max_urls: int) -> int:
        roots = [urljoin(base, "sitemap.xml")]
        seen: set[str] = set()
        url_count = 0
        index_count = 0
        while roots and url_count < max_urls:
            sitemap_url = roots.pop(0)
            if sitemap_url in seen:
                continue
            seen.add(sitemap_url)
            response = await self._get(client, sitemap_url)
            if response is None or response.status_code != 200:
                continue
            try:
                root = ElementTree.fromstring(response.text)
            except ElementTree.ParseError:
                continue
            is_index = _local_name(root.tag) == "sitemapindex"
            url_nodes = [node for node in root.iter()
                         if _local_name(node.tag) == "url"]
            by_loc: dict[str, Any] = {}
            for candidate in url_nodes:
                for child in candidate:
                    if _local_name(child.tag) == "loc":
                        loc = (child.text or "").strip()
                        if loc:
                            by_loc[loc] = candidate
                        break
            for node in root.iter():
                if _local_name(node.tag) not in ("loc", "url"):
                    continue
                if node is root:
                    continue
                loc = (node.text or "").strip()
                if not loc:
                    continue
                if is_index:
                    if self._in_scope_url(loc) and loc not in seen:
                        roots.append(loc)
                        index_count += 1
                    continue
                if not self._in_scope_url(loc):
                    continue
                priority = lastmod = changefreq = ""
                parent = by_loc.get(loc)
                if parent is not None:
                    for child in parent:
                        tag = _local_name(child.tag)
                        text = (child.text or "").strip()
                        if tag == "priority":
                            priority = text
                        elif tag == "lastmod":
                            lastmod = text
                        elif tag == "changefreq":
                            changefreq = text
                self.db.record_sitemap_url(
                    self.program_id, host, loc, priority, lastmod,
                    changefreq, "sitemap")
                url_count += 1
                if url_count >= max_urls:
                    break
        return url_count + index_count

    def _collect_technologies(self, host: str, response) -> int:
        from ..intel.intelligence import detect_technologies as detect
        hits = detect(dict(response.headers), response.text, self.db)
        body = (response.text or "")[:50000]
        for name, patterns in CMS_SIGNATURES.items():
            if any(re.search(p, body, re.IGNORECASE) for p in patterns):
                hits.append({"name": name, "category": "cms",
                             "method": "signature", "confidence": 70})
        for name in JS_FRAMEWORK_NAMES:
            if re.search(rf"(?i){re.escape(name)}", body):
                hits.append({"name": name, "category": "frontend",
                             "method": "signature", "confidence": 60})
        count = 0
        for hit in hits:
            name = hit.get("name", "")
            if not name:
                continue
            category = _category_for_tech(name, hit.get("category", "other"))
            self.db.record_technology_stack(
                self.program_id, host, name, category,
                hit.get("version", ""), hit.get("method", "signature"),
                int(hit.get("confidence", 50)), "web-intel")
            count += 1
        return count

    def _collect_page_parameters(self, host: str, base: str,
                                 response) -> int:
        count = 0
        for name, values in parse_qs(urlparse(base).query).items():
            self._record_parameter(host, base, "GET", name, "query",
                                   values[0] if values else "")
            count += 1
        for form in FORM_RE.findall(response.text or ""):
            method_match = re.search(r"""method\s*=\s*["']([^"']+)["']""",
                                     form, re.IGNORECASE)
            method = (method_match.group(1).upper()
                      if method_match else "GET")
            for tag in INPUT_RE.findall(form):
                attrs = dict(ATTR_RE.findall(tag))
                name = attrs.get("name", "")
                if not name:
                    continue
                hidden = attrs.get("type", "").lower() == "hidden"
                location = "hidden" if hidden else (
                    "body" if method == "POST" else "query")
                self._record_parameter(
                    host, base, "POST" if method == "POST" else "GET",
                    name, location, attrs.get("value", ""))
                count += 1
        for href in HREF_RE.findall(response.text or ""):
            parsed = urlparse(urljoin(base, href))
            if not parsed.query or not self._in_scope_url(parsed.geturl()):
                continue
            location = "api" if _is_api_path(parsed.path) else "query"
            method = "API" if location == "api" else "GET"
            clean = parsed._replace(query="", fragment="").geturl()
            for name, values in parse_qs(parsed.query).items():
                self._record_parameter(host, clean, method, name, location,
                                       values[0] if values else "")
                count += 1
        return count

    def _collect_sitemap_parameters(self, host: str, max_urls: int) -> int:
        count = 0
        for row in self.db.list_sitemap_urls(self.program_id, host,
                                             limit=max_urls):
            parsed = urlparse(row["url"])
            if not parsed.query:
                continue
            location = "api" if _is_api_path(parsed.path) else "query"
            method = "API" if location == "api" else "GET"
            for name, values in parse_qs(parsed.query).items():
                self._record_parameter(host, row["url"], method, name,
                                       location,
                                       values[0] if values else "")
                count += 1
        return count

    def _record_parameter(self, host: str, url: str, method: str,
                          name: str, location: str, value: str) -> None:
        value = value or ""
        self.db.record_web_parameter(
            self.program_id, host, url, method, name, location,
            _classify_parameter(name),
            hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()
            if value else "",
            value[:24], "web-intel")

    async def _collect_favicon(self, client: httpx.AsyncClient, host: str,
                               base: str) -> int:
        if not self.cfg.get("web_intel_fetch_favicon", True):
            return 0
        url = urljoin(base, "favicon.ico")
        response = await self._get(client, url)
        if response is None or response.status_code != 200:
            return 0
        content = response.content
        digest = hashlib.sha256(content).hexdigest()
        related: list[str] = []
        for cert in self.db.list_certs(host):
            for san in cert.get("sans", []):
                san = (san or "").lower().strip().rstrip(".")
                if san and san not in related:
                    related.append(san)
        technology = [h.get("name") for h in
                      detect_technologies(dict(response.headers), "")]
        self.db.record_favicon_fingerprint(
            self.program_id, host, url, digest, len(content),
            response.headers.get("content-type", ""),
            [t for t in technology if t], related, "favicon")
        return 1

    async def collect_queued(self, target: str) -> dict:
        from ..platform import AsyncWorker, DBQueue
        host = self._guard(target)
        queue_name = f"web-intel:{self.program_id}"
        queue = DBQueue(self.db, queue_name)
        queue.add(host)

        async def runner(root: str | None) -> dict:
            return await self.collect(root or host)

        worker = AsyncWorker(self.db, runner, f"web-intel-{self.program_id}",
                             queue=queue_name, poll_interval=0.1)
        await worker.run_forever(max_idle=1)
        return {"target": host, "queued": 1, "processed": worker.processed,
                "failed": worker.failed, "queue": queue_name}

    def parameters(self, host: str | None = None,
                   parameter_type: str | None = None) -> list[dict]:
        return self.db.list_web_parameters(
            self.program_id, _host(host) if host else None, parameter_type)

    def robots(self, host: str | None = None) -> list[dict]:
        return self.db.list_robots_entries(
            self.program_id, _host(host) if host else None)

    def sitemaps(self, host: str | None = None) -> list[dict]:
        return self.db.list_sitemap_urls(
            self.program_id, _host(host) if host else None)

    def favicons(self, host: str | None = None) -> list[dict]:
        return self.db.list_favicon_fingerprints(
            self.program_id, _host(host) if host else None)

    def technologies(self, host: str | None = None,
                     category: str | None = None) -> list[dict]:
        return self.db.list_technology_stacks(
            self.program_id, _host(host) if host else None, category)