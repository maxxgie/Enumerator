"""Browser-driven crawl with HAR capture feeding API testing.

The HTTP crawler cannot see requests a SPA makes after rendering.
:class:`BrowserCrawlEngine` drives a real browser (the existing
:class:`~scanner.platform.ops.browser_automation.BrowserDriver`
interface, Playwright by default), records a HAR file, then parses and
ingests every same-host request as an API endpoint via
``Database.add_endpoint`` — the same store ``api_discover`` /
``access_map`` / api_testing consume. Query and JSON body parameter
names are preserved (values are not), credential headers are reduced
to presence flags, and static assets are counted separately instead of
becoming endpoints.
"""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from typing import cast
from urllib.parse import parse_qsl, urljoin, urlsplit

__all__ = ["BrowserCrawlEngine", "ingest_entries", "parse_har"]

_STATIC_SUFFIXES = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif",
                    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map",
                    ".webp", ".avif", ".mp4", ".pdf")
_SENSITIVE_HEADERS = {"cookie", "authorization"}


def _header_names(headers) -> tuple[list[str], bool]:
    names, has_auth = [], False
    for h in headers or []:
        name = str(h.get("name") or "") if isinstance(h, dict) else str(h).split(":", 1)[0]
        if not name:
            continue
        lname = name.lower()
        if lname in _SENSITIVE_HEADERS:
            has_auth = True
            continue
        names.append(name)
    return names, has_auth


def _body_param_names(post_data) -> list[str]:
    if not post_data:
        return []
    text = post_data.get("text") if isinstance(post_data, dict) else None
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return sorted({k for k, _ in parse_qsl(text)})
    if isinstance(parsed, dict):
        return sorted(parsed.keys())
    return []


def parse_har(har: dict) -> list[dict]:
    """Normalize HAR entries into endpoint records (pure function)."""
    entries = (((har or {}).get("log") or {}).get("entries")) or []
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = req.get("url") or ""
        if not url:
            continue
        parts = urlsplit(url)
        method = (req.get("method") or "GET").upper()
        key = (method, parts.path)
        header_names, has_auth = _header_names(req.get("headers"))
        record = {
            "method": method, "url": url, "path": parts.path or "/",
            "host": parts.hostname or "",
            "params": sorted({k for k, _ in parse_qsl(parts.query)}
                             | set(_body_param_names(req.get("postData")))),
            "status": int(resp.get("status") or 0),
            "content_type": ((resp.get("content") or {}).get("mimeType")
                             or ""),
            "has_auth_header": has_auth,
            "header_names": header_names,
            "duration_ms": entry.get("time") or 0,
        }
        record["is_static"] = cast(str, record["path"]).lower().endswith(
            _STATIC_SUFFIXES)
        if key in seen and not record["is_static"]:
            continue
        seen.add(key)
        out.append(record)
    return out


def _entry_from_driver_request(req: dict) -> dict:
    url = req.get("url") or ""
    parts = urlsplit(url)
    return {"method": (req.get("method") or "GET").upper(), "url": url,
            "path": parts.path or "/", "host": parts.hostname or "",
            "params": sorted({k for k, _ in parse_qsl(parts.query)}),
            "status": int(req.get("status") or 0),
            "content_type": req.get("content_type", ""),
            "has_auth_header": False,
            "header_names": sorted((req.get("headers") or {}).keys()),
            "duration_ms": 0,
            "is_static": (parts.path or "").lower().endswith(
                _STATIC_SUFFIXES)}


def ingest_entries(db, program_id: int, records: list[dict],
                   hosts: set[str] | None = None) -> dict:
    """Persist parsed records as endpoints (same store api_testing reads)."""
    endpoints = js_assets = skipped = 0
    for rec in records:
        if hosts and rec.get("host") not in hosts:
            skipped += 1
            continue
        if rec.get("is_static"):
            js_assets += 1
            continue
        auth = "yes" if rec.get("has_auth_header") else "unknown"
        db.add_endpoint(
            program_id, rec["method"], rec["path"], rec.get("params") or [],
            auth, [rec["content_type"]] if rec.get("content_type") else [],
            "browser-har", None)
        endpoints += 1
    return {"endpoints": endpoints, "static_assets": js_assets,
            "skipped_offhost": skipped}


class BrowserCrawlEngine:
    """Crawl seed URLs in a real browser and ingest the observed APIs."""

    def __init__(self, db, program_id: int, cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db, program_id: int,
                    cfg: dict | None = None) -> BrowserCrawlEngine:
        return cls(db, program_id, cfg)

    def crawl(self, seed_urls: list[str], max_pages: int = 25,
              driver=None, har_path: str | None = None) -> dict:
        """Navigate seeds (following same-host links), ingest requests.

        Uses an injected driver (tests) or a HAR-recording Playwright
        driver. HAR data takes precedence when the driver wrote a file;
        otherwise the driver's in-memory ``requests`` list is used.
        """
        from .browser_automation import BrowserAutomationEngine

        engine = BrowserAutomationEngine.for_program(
            self.db, self.program_id, self.cfg)
        hosts = {urlsplit(u).hostname for u in seed_urls if u}
        hosts.discard(None)
        owns_driver = driver is None
        har_file = har_path
        if owns_driver:
            from .browser_automation import PlaywrightDriver

            if not har_file:
                har_file = str(Path(tempfile.mkdtemp(
                    prefix="enumerator-har-")) / "crawl.har")
            driver = PlaywrightDriver(
                headless=bool(self.cfg.get("browser_headless", True)),
                har_path=har_file)
        seen: set[str] = set()
        queue = list(seed_urls)
        pages = 0

        try:
            while queue and pages < max_pages:
                url = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                try:
                    engine._guard_url(url)
                except Exception:
                    continue
                try:
                    driver.navigate(url)
                except Exception:
                    continue
                pages += 1
                dom = ""
                try:
                    dom = driver.dom() or ""
                except Exception:
                    pass
                for href in re.findall(r'href=["\']([^"\']+)["\']',
                                       dom)[:100]:
                    nxt = urljoin(url, href)
                    if nxt not in seen and \
                            (urlsplit(nxt).hostname or "") in hosts:
                        queue.append(nxt)
        finally:
            if owns_driver:
                try:
                    driver.close()
                except Exception:
                    pass
        records: list[dict] = []
        if har_file and Path(har_file).is_file():
            try:
                records = parse_har(json.loads(
                    Path(har_file).read_text(encoding="utf-8")))
            except (ValueError, OSError):
                records = []
        if not records:
            records = [_entry_from_driver_request(r)
                       for r in (getattr(driver, "requests", []) or [])]
        stats = ingest_entries(self.db, self.program_id, records,
                               cast(set[str] | None, hosts))
        return {"pages": pages, "seeds": len(seed_urls), **stats,
                "har_path": har_file}
