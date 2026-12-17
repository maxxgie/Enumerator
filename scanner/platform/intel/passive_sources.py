"""Free passive URL sources: Wayback CDX, urlscan.io, Common Crawl.

Fetches historical URLs for a root domain from public archives (handlers in
``scanner.discovery.discovery``), dedupes them, and persists each as an
observed endpoint so crawl/API/research stages can profile archived surface
that current crawling may never reach (dead routes, old API versions,
retired admin paths). Contacts only the archive services, never the target.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qsl, urlsplit

from ...core.audit import AuditLog
from ...core.db import Database
from ...discovery.discovery import (
    hosts_from_urls,
    passive_commoncrawl,
    passive_urlscan,
    passive_wayback_urls,
)

_SOURCES = {
    "wayback": passive_wayback_urls,
    "urlscan": passive_urlscan,
    "commoncrawl": passive_commoncrawl,
}


@dataclass
class PassiveSourceEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> PassiveSourceEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def _audit(self) -> AuditLog:
        return AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl"))

    async def collect_async(self, root: str,
                            sources: tuple[str, ...] = ("wayback", "urlscan",
                                                        "commoncrawl"),
                            transport=None) -> dict:
        root = root.lower().strip().rstrip(".")
        limit = int(self.cfg.get("passive_limit") or 1000)
        audit = self._audit()
        stats: dict[str, dict] = {}
        all_hosts: set[str] = set()
        for name in sources:
            fetcher = _SOURCES.get(name)
            if fetcher is None:
                stats[name] = {"error": "unknown source"}
                continue
            kwargs: dict = {"audit": audit, "timeout": float(
                self.cfg.get("http_timeout", 20.0)), "transport": transport}
            if name == "urlscan":
                kwargs["api_key"] = str(self.cfg.get("urlscan_api_key") or "")
            try:
                urls = await cast(Callable[..., Any], fetcher)(root, **kwargs)
            except TypeError:
                urls = await cast(Callable[..., Any], fetcher)(root, audit=audit)
            stored = 0
            seen: set[str] = set()
            for url in urls:
                if url in seen:
                    continue
                seen.add(url)
                params = sorted({k for k, _ in parse_qsl(
                    urlsplit(url).query, keep_blank_values=True)})
                self.db.add_endpoint(self.program_id, "GET", url,
                                     params=params, source=f"passive-{name}")
                stored += 1
                if stored >= limit:
                    break
            hosts = hosts_from_urls(urls, root)
            all_hosts |= hosts
            stats[name] = {"urls": len(urls), "stored": stored,
                           "hosts": len(hosts)}
        return {"root": root, "sources": stats,
                "hosts": sorted(all_hosts)[:500],
                "stored": sum(s.get("stored", 0) for s in stats.values())}

    def collect(self, root: str,
                sources: tuple[str, ...] = ("wayback", "urlscan",
                                            "commoncrawl"),
                transport=None) -> dict:
        return asyncio.run(self.collect_async(root, sources,
                                              transport=transport))


__all__ = ["PassiveSourceEngine"]
