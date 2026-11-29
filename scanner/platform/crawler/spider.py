from __future__ import annotations

from urllib.parse import urlparse

from ...core.scope import ProgramScope, ScopeError
from ..crawl.canonical import canonicalize
from ..crawl.priority import priority_for
from ..crawl.robots import RobotsRules
from .scheduler import PriorityScheduler


class Spider:
    def __init__(self, scope: ProgramScope, robots: RobotsRules | None = None,
                 respect_robots: bool = True, max_hosts: int = 10,
                 max_pending: int | None = None):
        self.scope = scope
        self.robots = robots or RobotsRules()
        self.respect_robots = respect_robots
        self.max_hosts = max_hosts
        self.scheduler = PriorityScheduler(max_pending=max_pending)
        self.hosts: set[str] = set()

    def in_scope(self, url: str) -> bool:
        host = urlparse(url).hostname or ""
        return not self.scope.rules or self.scope.is_in_scope(host)

    def guard(self, url: str) -> str:
        host = urlparse(url).hostname or ""
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope crawl target: {host}")
        return canonicalize(url)

    def enqueue(self, url: str, depth: int = 0, source: str = "seed") -> bool:
        canonical = self.guard(url)
        host = (urlparse(canonical).hostname or "").lower()
        if host not in self.hosts and len(self.hosts) >= self.max_hosts:
            return False
        if self.respect_robots and not self.robots.allowed(canonical):
            return False
        if not self.scheduler.enqueue(canonical, depth, source,
                                      priority_for(canonical, depth)):
            return False
        self.hosts.add(host)
        return True