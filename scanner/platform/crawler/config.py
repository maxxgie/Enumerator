from __future__ import annotations

from dataclasses import asdict, dataclass, fields

from ...version import USER_AGENT


@dataclass
class CrawlerConfig:
    max_pages: int = 100
    max_depth: int = 3
    max_hosts: int = 10
    concurrency: int = 10
    timeout: float = 15.0
    respect_robots: bool = True
    render_js: bool = False
    user_agent: str = USER_AGENT

    @classmethod
    def from_mapping(cls, data: dict | None) -> CrawlerConfig:
        data = data or {}
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})

    def to_engine_cfg(self) -> dict:
        return {
            "crawl_max_pages": self.max_pages,
            "crawl_max_depth": self.max_depth,
            "crawl_max_hosts": self.max_hosts,
            "crawl_concurrency": self.concurrency,
            "crawl_timeout": self.timeout,
            "crawl_respect_robots": self.respect_robots,
            "crawl_render_js": self.render_js,
            "user_agent": self.user_agent,
        }

    def as_dict(self) -> dict:
        return asdict(self)