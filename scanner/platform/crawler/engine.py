from __future__ import annotations

from ...core.db import Database
from ...core.scope import ProgramScope
from ..auth.session_manager import SessionManager
from ..crawl import CrawlEngine
from ..crawler.config import CrawlerConfig


class CrawlerEngine(CrawlEngine):
    """Integrated crawler facade over the durable Spec 04 engine."""

    def __init__(self, *args, session_manager: SessionManager | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        if session_manager is not None:
            self.with_session_manager(session_manager)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    transport=None,
                    session_manager: SessionManager | None = None) -> CrawlerEngine:
        config = CrawlerConfig.from_mapping(cfg)
        engine_cfg = config.to_engine_cfg()
        engine_cfg.update({
            k: v for k, v in (cfg or {}).items()
            if k.startswith("crawl_") or k == "user_agent"
        })
        engine = cls(db=db, program_id=program_id,
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   cfg=engine_cfg, transport=transport)
        if session_manager is not None:
            engine.with_session_manager(session_manager)
        return engine

    async def crawl_with_auth(self, seed: str, auth_profile_id: int,
                              job_id: int | None = None, max_pages: int | None = None,
                              max_depth: int | None = None,
                              respect_robots: bool | None = None,
                              render_js: bool | None = None,
                              extra_seeds: list[str] | None = None) -> dict:
        """Crawl with a robust auth profile ID."""
        if self.session_manager is None:
            raise ValueError("SessionManager not configured")
        return await self.crawl(
            seed, auth_profile_id=auth_profile_id, job_id=job_id,
            max_pages=max_pages, max_depth=max_depth,
            respect_robots=respect_robots, render_js=render_js,
            extra_seeds=extra_seeds)

    async def resume(self, job_id: int) -> dict:
        job = self.db.get_crawl_job(job_id)
        if job is None:
            raise ValueError(f"unknown crawl job: {job_id}")
        if job["program_id"] != self.program_id:
            raise ValueError("crawl job belongs to another program")
        pending = [u["url"] for u in self.db.list_crawl_urls(
            self.program_id, job_id, limit=5000) if u.get("status", 0) == 0]
        cfg = job.get("config") or {}
        auth_profile_id = cfg.get("auth_profile_id")
        if auth_profile_id is not None:
            return await self.crawl_with_auth(
                job["seed"], auth_profile_id, job_id=job_id, extra_seeds=pending,
                max_pages=cfg.get("max_pages"),
                max_depth=cfg.get("max_depth"),
                respect_robots=cfg.get("respect_robots"),
                render_js=cfg.get("render_js"))
        return await self.crawl(
            job["seed"], job_id=job_id, extra_seeds=pending,
            max_pages=cfg.get("max_pages"),
            max_depth=cfg.get("max_depth"),
            respect_robots=cfg.get("respect_robots"),
            render_js=cfg.get("render_js"))