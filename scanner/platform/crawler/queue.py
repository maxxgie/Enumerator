from __future__ import annotations

import asyncio

from ...core.db import Database
from ..crawler.engine import CrawlerEngine
from ..infra.tasks import TaskQueue, TaskWorker

CRAWL_TASK = "crawler.run"
CRAWL_URL_TASK = "crawl_url"
CRAWL_QUEUE = "crawler"


def enqueue_crawl(db: Database, program_id: int, seed: str,
                  config: dict | None = None, queue: str = "crawler",
                  priority: int = 0) -> dict:
    job_id = db.create_crawl_job(program_id, seed, config)
    task_id = TaskQueue(db).enqueue(
        CRAWL_TASK,
        {"program_id": program_id, "job_id": job_id, "seed": seed},
        queue=queue, priority=priority)
    return {"job_id": job_id, "task_id": task_id, "queue": queue}


def enqueue_resume(db: Database, program_id: int, job_id: int,
                   queue: str = "crawler", priority: int = 0) -> dict:
    task_id = TaskQueue(db).enqueue(
        CRAWL_TASK,
        {"program_id": program_id, "job_id": job_id, "resume": True},
        queue=queue, priority=priority)
    return {"job_id": job_id, "task_id": task_id, "queue": queue}


def make_handler(db: Database, cfg: dict | None = None,
                 transport=None):
    def handler(payload: dict) -> dict:
        program_id = int(payload["program_id"])
        engine = CrawlerEngine.for_program(db, program_id, cfg, transport)
        if payload.get("resume"):
            return asyncio.run(engine.resume(int(payload["job_id"])))
        return asyncio.run(engine.crawl(
            payload["seed"], job_id=payload.get("job_id"),
            auth_profile=payload.get("auth_profile"),
            max_pages=payload.get("max_pages"),
            max_depth=payload.get("max_depth"),
            respect_robots=payload.get("respect_robots"),
            render_js=payload.get("render_js")))
    return handler


def make_single_url_handler(db: Database, cfg: dict | None = None,
                            transport=None):
    """Handler for classification-aware single-URL refresh tasks.

    Deep assessment enqueues ``crawl_url`` tasks (name ``CRAWL_URL_TASK``,
    queue ``CRAWL_QUEUE``) for profiled endpoints it wants re-crawled.
    The handler performs a one-page crawl of the already-discovered,
    in-scope URL (scope is re-checked by ``CrawlerEngine.crawl``'s
    guard) so the URL/params/forms are refreshed without re-running a
    full site crawl from that seed. Robots politeness defaults off for
    the refresh because the URL was previously discovered inside the
    authorized scope; callers may re-enable it via the payload.
    """

    def handler(payload: dict) -> dict:
        program_id = int(payload["program_id"])
        url = str(payload["url"])
        engine = CrawlerEngine.for_program(db, program_id, cfg, transport)
        result = asyncio.run(engine.crawl(
            url,
            max_pages=1,
            max_depth=1,
            respect_robots=bool(payload.get("respect_robots", False)),
            render_js=payload.get("render_js")))
        return {"url": url,
                "method": payload.get("method") or "GET",
                "classifications": payload.get("classifications") or [],
                "crawl_priority": payload.get("crawl_priority"),
                **result}

    return handler


class CrawlerTaskWorker(TaskWorker):
    def __init__(self, db: Database, name: str = "crawler-1",
                 cfg: dict | None = None, queue: TaskQueue | None = None,
                 transport=None):
        super().__init__(queue or TaskQueue(db), name,
                         {CRAWL_TASK: make_handler(db, cfg, transport),
                          CRAWL_URL_TASK: make_single_url_handler(
                              db, cfg, transport)})