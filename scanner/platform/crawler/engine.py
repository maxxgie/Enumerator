from __future__ import annotations

from ...core.db import Database
from ...core.scope import ProgramScope
from ..crawl.engine import CrawlEngine
from .config import CrawlerConfig


class CrawlerEngine(CrawlEngine):
    """Integrated crawler facade over the durable Spec 04 engine."""

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    transport=None) -> "CrawlerEngine":
        config = CrawlerConfig.from_mapping(cfg)
        engine_cfg = config.to_engine_cfg()
        engine_cfg.update({
            k: v for k, v in (cfg or {}).items()
            if k.startswith("crawl_") or k == "user_agent"
        })
        return cls(db=db, program_id=program_id,
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   cfg=engine_cfg, transport=transport)

    async def resume(self, job_id: int) -> dict:
        job = self.db.get_crawl_job(job_id)
        if job is None:
            raise ValueError(f"unknown crawl job: {job_id}")
        if job["program_id"] != self.program_id:
            raise ValueError("crawl job belongs to another program")
        pending = [u["url"] for u in self.db.list_crawl_urls(
            self.program_id, job_id, limit=5000) if u.get("status", 0) == 0]
        cfg = job.get("config") or {}
        return await self.crawl(
            job["seed"], job_id=job_id, extra_seeds=pending,
            max_pages=cfg.get("max_pages"),
            max_depth=cfg.get("max_depth"),
            respect_robots=cfg.get("respect_robots"),
            render_js=cfg.get("render_js"))