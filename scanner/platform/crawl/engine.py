from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlparse, urlunsplit
from xml.etree import ElementTree

import httpx

from ...core.audit import AuditLog
from ...core.crypto_store import load_key
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..auth.session_manager import SessionManager
from ..crawl.canonical import canonicalize, has_query, is_api
from ..crawl.priority import priority_for
from ..recon.web_intel import JS_ENDPOINT_RE, LIB_RE, SECRET_PATTERNS
from .robots import RobotsRules


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict] = []
        self._form: dict | None = None
        self._textarea: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag.lower() == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag.lower() == "form":
            self._form = {"action": values.get("action", ""),
                          "method": (values.get("method") or "GET").upper(),
                          "fields": []}
            self.forms.append(self._form)
        elif tag.lower() == "input" and self._form is not None:
            name = values.get("name", "")
            if name:
                self._form["fields"].append({
                    "name": name, "type": values.get("type", "text"),
                    "value": values.get("value", "")})
        elif tag.lower() == "textarea" and self._form is not None:
            name = values.get("name", "")
            if name:
                self._textarea = {"name": name, "type": "textarea", "value": ""}
                self._form["fields"].append(self._textarea)

    def handle_data(self, data: str) -> None:
        if self._textarea is not None:
            self._textarea["value"] += data

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "textarea":
            self._textarea = None
        if tag.lower() == "form":
            self._form = None
            self._textarea = None


_ENTRY_WORDS = {
    "start", "launch", "enter", "begin", "login", "signin", "signup",
    "register", "auth", "account", "app", "application", "dashboard",
    "console", "portal", "admin", "user", "users", "member", "home",
    "welcome", "main", "index", "access", "open", "go",
}

_ASSET_SUFFIXES = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".zip", ".pdf", ".gz", ".woff", ".woff2", ".ttf", ".mp4", ".mp3",
    ".xml",
)


def derive_entry_candidates(pages: list[dict], *, host: str,
                            limit: int = 12,
                            exclude: set[str] | None = None) -> list[str]:
    """Rank app-entry candidates from links on already-crawled pages.

    ``pages`` are crawl rows (``{"url": ..., "body": ...}``). Links are
    extracted case-insensitively (pages in the wild use ``<A HREF=...>``),
    resolved against their source page, and filtered to the same host.
    Candidates that were linked but never crawled (robots, depth or page
    budget skipped them) rank highest, followed by auth/app-shaped paths
    (``/start``, ``/login``, ``/app/...``). Static assets are excluded.
    Returns absolute canonical URLs, best first.
    """
    crawled: set[str] = set()
    for page in pages or []:
        if page.get("url"):
            crawled.add(canonicalize(page["url"]))
    crawled |= {canonicalize(u) for u in (exclude or set()) if u}
    wanted = (host or "").lower()

    def _score(url: str) -> int:
        parsed = urlparse(url)
        score = 1
        if url not in crawled:
            score += 4
        tokens = [t.lower() for t in re.split(r"[^A-Za-z0-9]+", parsed.path or "") if t]
        score += 3 * sum(1 for t in tokens if t in _ENTRY_WORDS)
        if len(tokens) == 1:
            score += 1
        return score

    scores: dict[str, int] = {}
    for page in pages or []:
        base = page.get("url") or ""
        if not base:
            continue
        parser = _PageParser()
        try:
            parser.feed(page.get("body") or "")
            parser.close()
        except Exception:
            continue
        targets = list(parser.links)
        targets += [f["action"] for f in parser.forms if f.get("action")]
        for href in targets:
            absolute = urljoin(base, href).split("#", 1)[0]
            parsed = urlparse(absolute)
            if parsed.scheme not in ("http", "https"):
                continue
            if (parsed.hostname or "").lower() != wanted:
                continue
            if parsed.path.lower().endswith(_ASSET_SUFFIXES):
                continue
            canonical = canonicalize(absolute)
            scores[canonical] = max(scores.get(canonical, 0), _score(canonical))
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    return [u for u, _ in ranked[:max(0, limit)]]


@dataclass
class CrawlEngine:
    db: Database
    program_id: int
    scope: ProgramScope
    cfg: dict = field(default_factory=dict)
    transport: httpx.AsyncBaseTransport | None = None
    session_manager: SessionManager | None = field(default=None, repr=False)

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None) -> CrawlEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def with_session_manager(self, session_manager: SessionManager) -> CrawlEngine:
        """Attach a SessionManager for authenticated crawling."""
        self.session_manager = session_manager
        return self

    def _in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        return self.scope.is_in_scope(host)

    def _guard(self, url: str) -> str:
        host = urlparse(url).hostname or ""
        if not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope crawl target: {host}")
        return canonicalize(url)

    async def _get(self, client: httpx.AsyncClient, url: str):
        try:
            return await client.get(url)
        except Exception as exc:
            self.db.record_intel(self.program_id, url, "web_error", "crawl",
                                 10, {"error": str(exc)})
            return None

    async def _resolve_scheme(self, url: str, timeout: float,
                              cache: dict[str, str]) -> str:
        """Fall back from an unreachable https seed to plain http.

        Targets are stored as bare hosts, so workflow seeds default to
        https; http-only hosts (common for legacy/demo apps) otherwise
        crawl zero pages with no signal.
        """
        parsed = urlparse(url)
        if parsed.scheme != "https":
            return url
        host = (parsed.hostname or "").lower()
        scheme = cache.get(host)
        if scheme is None:
            probe = await self._get_raw_client(timeout, {}, None, url)
            scheme = "https" if probe is not None else "http"
            cache[host] = scheme
        if scheme == "https":
            return url
        AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl")).write(
            "crawl_scheme_fallback", seed=url, source="crawler")
        return urlunsplit(("http", parsed.netloc, parsed.path,
                           parsed.query, parsed.fragment))

    async def crawl(self, seed: str, auth_profile: str | None = None,
                    auth_profile_id: int | None = None,
                    job_id: int | None = None, max_pages: int | None = None,
                    max_depth: int | None = None,
                    respect_robots: bool | None = None,
                    render_js: bool | None = None,
                    extra_seeds: list[str] | None = None,
                    identity_name: str | None = None,
                    allow_robots_blocked_seeds: bool = False) -> dict:
        seed_url = self._guard(seed)
        max_pages = int(max_pages or self.cfg.get("crawl_max_pages", 100))
        max_depth = int(max_depth or self.cfg.get("crawl_max_depth", 3))
        max_hosts = int(self.cfg.get("crawl_max_hosts", 10))
        respect = (self.cfg.get("crawl_respect_robots", True)
                   if respect_robots is None else respect_robots)
        render = (self.cfg.get("crawl_render_js", False)
                  if render_js is None else render_js)
        if not respect:
            AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl")).write(
                "crawl_robots_override", seed=seed_url,
                source="crawler")
        timeout = float(self.cfg.get("crawl_timeout", 15.0))
        concurrency = int(self.cfg.get("crawl_concurrency", 10))
        scheme_cache: dict[str, str] = {}
        # Only probe unauthenticated crawls: an authenticated pass must honor
        # the caller's seed scheme, and a credential-less probe request
        # against a login-gated https host is the wrong signal anyway.
        probe_schemes = (auth_profile is None and auth_profile_id is None
                         and identity_name is None
                         and self.session_manager is None)
        if probe_schemes:
            seed_url = await self._resolve_scheme(seed_url, timeout, scheme_cache)
            resolved_extras = [await self._resolve_scheme(
                self._guard(extra), timeout, scheme_cache)
                for extra in extra_seeds or []]
        else:
            resolved_extras = [self._guard(extra) for extra in extra_seeds or []]
        if job_id is None:
            auth_info = auth_profile
            if auth_profile_id is not None:
                auth_info = f"robust:{auth_profile_id}"
            job_id = self.db.create_crawl_job(
                self.program_id, seed_url,
                {"max_pages": max_pages, "max_depth": max_depth,
                 "respect_robots": respect, "render_js": render,
                 "auth_profile": auth_info})
        self.db.update_crawl_job(job_id, "running")

        cookies: dict[str, str] = {}
        headers: dict[str, str] = {}
        storage_state: dict | None = None
        client: httpx.AsyncClient | None = None

        # Use new SessionManager for robust auth profiles
        if auth_profile_id is not None and self.session_manager is not None:
            # Ensure valid session
            valid = await self.session_manager.ensure_valid_session(auth_profile_id)
            if not valid:
                # Try to login
                valid = await self.session_manager.login(auth_profile_id)
            if not valid:
                raise ValueError(f"Failed to establish session for auth profile {auth_profile_id}")

            # Create authenticated client
            client = await self.session_manager.create_client(auth_profile_id, timeout=timeout)
        elif auth_profile:
            # Legacy auth profile support
            session = self.db.get_crawl_session(self.program_id, auth_profile)
            if session is None:
                # Fall back to the unified identity pool (auth_profiles /
                # scan_auth_profiles) so crawl auth_profile names work
                # regardless of which store the operator used.
                from ..auth.identity import IdentityPool

                ident = IdentityPool(self.db, self.program_id).get(auth_profile)
                if ident is None:
                    raise ValueError(f"unknown crawl auth profile: {auth_profile}")
                cookies = dict(ident.cookies)
                headers = dict(ident.auth_headers())
                storage_state = ident.storage_state
            else:
                from cryptography.fernet import Fernet
                token = session["cookies_encrypted"]
                if token:
                    cookies = json.loads(Fernet(load_key()).decrypt(token.encode()).decode())
                state_token = session["storage_state_encrypted"]
                if state_token:
                    storage_state = json.loads(
                        Fernet(load_key()).decrypt(state_token.encode()).decode())

        if identity_name and client is None:
            from ..auth.identity import IdentityPool

            pool = IdentityPool(self.db, self.program_id)
            ident = pool.get(identity_name)
            if ident is None:
                raise ValueError(f"unknown identity: {identity_name}")
            await pool.ensure_session(ident)
            cookies = dict(ident.cookies)
            headers = dict(ident.auth_headers())
            storage_state = ident.storage_state_for_browser() or storage_state

        robots = RobotsRules()
        sitemap_seeds: list[str] = []
        if respect:
            if client is None:
                client = httpx.AsyncClient(
                    timeout=timeout, follow_redirects=True, cookies=cookies,
                    headers={"User-Agent": self.cfg.get("user_agent",
                                                    USER_AGENT),
                             **headers},
                    transport=self.transport)
            response = await self._get_raw_client(timeout, cookies, storage_state,
                                                  urljoin(seed_url, "/robots.txt"),
                                                  headers=headers)
            if response is not None and response.status_code == 200:
                robots = RobotsRules.from_text(response.text)
                for sitemap in robots.sitemaps:
                    if self._in_scope(sitemap):
                        sitemap_seeds.append(sitemap)

        queue: asyncio.PriorityQueue = asyncio.PriorityQueue()
        seen: set[str] = set()
        hosts: set[str] = set()
        pages = params = forms = js_files = 0
        stop = False
        sequence = 0

        async def enqueue(url: str, depth: int, source: str,
                          force: bool = False) -> None:
            nonlocal sequence
            canonical = canonicalize(url)
            if canonical in seen or depth > max_depth or not self._in_scope(canonical):
                return
            host = (urlparse(canonical).hostname or "").lower()
            if host not in hosts and len(hosts) >= max_hosts:
                return
            if respect and not robots.allowed(canonical):
                if not force:
                    return
                # Explicit operator/workflow-derived entry seed: robots
                # politeness yields to the authorized scan scope, but the
                # bypass is audit-logged per seed.
                AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl")).write(
                    "crawl_robots_override_seed", url=canonical, source=source)
            seen.add(canonical)
            hosts.add(host)
            score = priority_for(canonical, depth, has_query(canonical))
            queue.put_nowait((score, sequence, canonical, depth, source, force))
            sequence += 1

        await enqueue(seed_url, 0, "seed")
        for extra in resolved_extras:
            await enqueue(extra, 0, "resume",
                          force=allow_robots_blocked_seeds)
        for sitemap in sitemap_seeds:
            for loc in await self._sitemap_urls(sitemap):
                await enqueue(loc, 0, "sitemap")

        if client is None:
            client = httpx.AsyncClient(
                timeout=timeout, follow_redirects=True, cookies=cookies,
                headers={"User-Agent": self.cfg.get("user_agent",
                                                USER_AGENT),
                         **headers},
                transport=self.transport)

        semaphore = asyncio.Semaphore(concurrency)

        async def worker() -> None:
            nonlocal pages, params, forms, js_files, stop
            # Workers must keep draining the queue after `stop` is set:
            # exiting early leaves items without task_done(), so
            # queue.join() below would hang forever once max_pages hits.
            while True:
                try:
                    _, _, url, depth, source, forced = await queue.get()
                except asyncio.CancelledError:
                    raise
                try:
                    if stop:
                        continue
                    async with semaphore:
                        if stop:
                            continue
                        response = await self._get(client, url)
                    if response is None:
                        continue
                    pages += 1
                    body = response.text or ""
                    parser = _PageParser()
                    parser.feed(body)
                    parser.close()
                    page_params = parse_qs(urlparse(url).query)
                    for name, values in page_params.items():
                        params += 1
                        self.db.record_crawl_param_for_url(
                            job_id, url, name, "query",
                            values[0] if values else "")
                    for form in parser.forms:
                        forms += 1
                        self.db.record_crawl_form_for_url(
                            job_id, url, form["action"], form["method"],
                            form["fields"])
                        for field_item in form["fields"]:
                            location = ("hidden"
                                        if field_item["type"].lower() == "hidden"
                                        else ("body" if form["method"] == "POST"
                                              else "query"))
                            params += 1
                            self.db.record_crawl_param_for_url(
                                job_id, url, field_item["name"], location,
                                field_item["value"])
                    response_id = self.db.add_web_url(
                        self.program_id, url, "GET", response.status_code,
                        response.headers.get("content-type", ""), depth,
                        list(page_params), parser.forms, dict(response.headers),
                        hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
                        body=body)
                    crawl_url_id = self.db.record_crawl_url(
                        job_id, url, "GET", response.status_code,
                        response.headers.get("content-type", ""), depth,
                        priority_for(url, depth, bool(page_params)), source,
                        response_id, {"method": "GET", "url": url},
                        dict(response.headers),
                        hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
                        len(response.content), body=body, error="",
                        fetched_at=datetime.now(UTC).isoformat())
                    if is_api(url):
                        self.db.add_endpoint(
                            self.program_id, "GET", urlparse(url).path,
                            list(page_params), "unknown", [], "crawler",
                            response_id)
                    for name, values in page_params.items():
                        self.db.add_parameter(
                            self.program_id, name, "query",
                            values[0] if values else "", "crawler",
                            response_id, crawl_url_id)
                    for form in parser.forms:
                        for field_item in form["fields"]:
                            location = ("hidden"
                                        if field_item["type"].lower() == "hidden"
                                        else ("body" if form["method"] == "POST"
                                              else "query"))
                            self.db.add_parameter(
                                self.program_id, field_item["name"], location,
                                field_item["value"], "crawler",
                                response_id, crawl_url_id)
                    for href in parser.links:
                        # Links found on a page reached via a forced entry
                        # seed inherit the robots override: application
                        # subtrees behind such an entry (instance paths,
                        # login flows) are otherwise unreachable.
                        await enqueue(urljoin(url, href), depth + 1, "link",
                                      force=forced)
                    for src in parser.scripts:
                        script_url = urljoin(url, src)
                        if self._in_scope(script_url):
                            js_files += await self._collect_js(client, script_url)
                    if render:
                        await self._render(url, job_id, storage_state)
                    if pages >= max_pages:
                        stop = True
                finally:
                    queue.task_done()

        workers = [asyncio.create_task(worker())
                   for _ in range(max(1, concurrency))]
        try:
            await queue.join()
        finally:
            for task in workers:
                task.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await client.aclose()
        stats = {"pages": pages, "urls": len(seen), "params": params,
                 "forms": forms, "js_files": js_files}
        self.db.update_crawl_job(job_id, "completed", stats)
        self.db.record_intel(self.program_id, seed_url, "crawl", "crawl",
                             80, stats)
        return {"job_id": job_id, **stats}

    async def _get_raw_client(self, timeout: float, cookies: dict,
                              storage_state: dict | None, url: str,
                              headers: dict | None = None):
        client = httpx.AsyncClient(timeout=timeout, follow_redirects=True,
                                   cookies=cookies, headers=headers or {},
                                   transport=self.transport)
        try:
            return await client.get(url)
        except Exception:
            return None
        finally:
            await client.aclose()

    async def _sitemap_urls(self, url: str) -> list[str]:
        response = await self._get_raw_client(
            float(self.cfg.get("crawl_timeout", 15.0)), {}, None, url)
        if response is None or response.status_code != 200:
            return []
        try:
            root = ElementTree.fromstring(response.text)
        except ElementTree.ParseError:
            return []
        urls = []
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1].lower() != "loc":
                continue
            loc = (node.text or "").strip()
            if loc and self._in_scope(loc):
                urls.append(loc)
        return urls

    async def _collect_js(self, client: httpx.AsyncClient, url: str) -> None:
        response = await self._get(client, url)
        if response is None or response.status_code != 200:
            return 0
        body = response.text or ""
        endpoints = sorted(set(JS_ENDPOINT_RE.findall(body)))[:200]
        secrets = []
        for kind, pattern in SECRET_PATTERNS.items():
            match = pattern.search(body)
            if match:
                raw = match.group(0)
                secrets.append({"kind": kind,
                                "hash": hashlib.sha256(raw.encode()).hexdigest(),
                                "preview": raw[:6] + "***"})
        libraries = sorted({
            f"{m.group(1)}@{m.group(2)}" if m.group(2) else m.group(1)
            for m in LIB_RE.finditer(body)})
        self.db.add_js_file(
            self.program_id, url,
            hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest(),
            len(body), "", endpoints, secrets, libraries)
        return 1

    async def _render(self, url: str, job_id: int,
                      storage_state: dict | None = None) -> None:
        try:
            from playwright.async_api import async_playwright
        except Exception:
            return
        captured: list[dict] = []
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch()
                ctx_kwargs: dict = {}
                if storage_state:
                    ctx_kwargs["storage_state"] = storage_state
                if hasattr(browser, "new_context"):
                    context = await browser.new_context(**ctx_kwargs)
                    page = await context.new_page()
                else:  # minimal fakes / older drivers
                    page = await browser.new_page()

                def _on_request(req) -> None:
                    try:
                        if self._in_scope(req.url) and req.url != url:
                            captured.append({"url": req.url,
                                             "method": req.method,
                                             "resource_type": req.resource_type})
                    except Exception:
                        pass

                try:
                    page.on("request", _on_request)
                except Exception:
                    pass  # request capture is best-effort
                await page.goto(url, wait_until="networkidle")
                dom = await page.content()
                await browser.close()
            self.db.record_crawl_url(job_id, canonicalize(url), "GET", 200,
                                     "text/html", 0, priority_for(url),
                                     "render", dom_snapshot=dom[:200000])
            for item in captured[:200]:
                req_url = item["url"]
                self.db.record_crawl_url(
                    job_id, canonicalize(req_url), item["method"], 0,
                    item.get("resource_type", ""), 0, priority_for(req_url),
                    "render-request")
                if is_api(req_url):
                    parsed = urlparse(req_url)
                    self.db.add_endpoint(
                        self.program_id, item["method"], parsed.path,
                        list(parse_qs(parsed.query)), "unknown", [],
                        "rendered-crawl", None)
        except Exception:
            return

    def export_graph(self, job_id: int | None = None) -> dict:
        rows = self.db.list_crawl_urls(
            self.program_id, job_id, limit=5000)
        job = self.db.get_crawl_job(job_id) if job_id else None
        seed = (job or {}).get("seed", "")
        nodes = [{"id": r["id"], "url": r["url"], "depth": r["depth"],
                  "priority": r["priority"], "status": r["status"],
                  "source": r["discovered_from"]} for r in rows]
        edges = [{"from": seed, "to": r["url"]}
                 for r in rows if r["depth"] == 0 and seed]
        return {"job_id": job_id, "seed": seed,
                "nodes": nodes, "edges": edges}

    async def import_sitemap(self, path: str) -> dict:
        if path.startswith(("http://", "https://")):
            if not self._in_scope(path):
                raise ScopeError(f"out-of-scope sitemap: {path}")
            response = await self._get_raw_client(
                float(self.cfg.get("crawl_timeout", 15.0)), {}, None, path)
            if response is None or response.status_code != 200:
                raise ValueError(f"sitemap fetch failed: {path}")
            body = response.text
        else:
            body = open(path, encoding="utf-8").read()
        root = ElementTree.fromstring(body)
        job_id = self.db.create_crawl_job(self.program_id, path,
                                          {"kind": "sitemap"})
        count = 0
        for node in root.iter():
            if node.tag.rsplit("}", 1)[-1].lower() != "loc":
                continue
            loc = (node.text or "").strip()
            if not loc or not self._in_scope(loc):
                continue
            self.db.record_crawl_url(job_id, canonicalize(loc), "GET", 0,
                                     "sitemap", 0, priority_for(loc),
                                     "sitemap")
            count += 1
        self.db.update_crawl_job(job_id, "completed", {"urls": count})
        return {"job_id": job_id, "urls": count}

    async def import_archive(self, path: str) -> dict:
        data = json.loads(open(path, encoding="utf-8").read())
        urls = data.get("urls", data) if isinstance(data, dict) else data
        job_id = self.db.create_crawl_job(self.program_id, "archive",
                                          {"source": path})
        count = 0
        for item in urls:
            url = item if isinstance(item, str) else item.get("url", "")
            if not url or not self._in_scope(url):
                continue
            self.db.record_crawl_url(job_id, canonicalize(url), "GET", 0,
                                     "archive", 0, priority_for(url),
                                     "archive")
            count += 1
        self.db.update_crawl_job(job_id, "completed",
                                 {"urls": count, "pages": 0})
        return {"job_id": job_id, "urls": count}