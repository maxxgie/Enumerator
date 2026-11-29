from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse


@dataclass
class RobotsRules:
    rules: dict[str, list[tuple[str, str]]] = field(default_factory=dict)
    sitemaps: list[str] = field(default_factory=list)

    @classmethod
    def from_text(cls, text: str) -> "RobotsRules":
        groups: dict[str, list[tuple[str, str]]] = {}
        agents: list[str] = []
        last_agent: str | None = None
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, value = line.split(":", 1)
            key = key.strip().lower()
            value = value.strip()
            if key == "user-agent":
                if not agents or last_agent is not None:
                    agents = [value.lower()]
                    last_agent = None
                else:
                    agents.append(value.lower())
            elif key in ("allow", "disallow") and agents:
                for agent in agents:
                    groups.setdefault(agent, []).append((key, value))
                last_agent = value
            elif key == "sitemap":
                pass
        sitemaps = []
        for raw in (text or "").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line.lower().startswith("sitemap:"):
                value = line.split(":", 1)[1].strip()
                if value:
                    sitemaps.append(value)
        return cls(rules=groups, sitemaps=sitemaps)

    def allowed(self, url: str, user_agent: str = "*") -> bool:
        path = urlparse(url).path or "/"
        agent = (user_agent or "*").lower()
        candidates = [agent, "*"]
        best: tuple[int, bool] | None = None
        for name in candidates:
            for kind, rule in self.rules.get(name, []):
                if not rule:
                    if best is None:
                        best = (0, kind == "allow")
                    continue
                if path.startswith(rule):
                    length = len(rule)
                    if best is None or length > best[0]:
                        best = (length, kind == "allow")
                    elif length == best[0] and kind == "allow":
                        best = (length, True)
        return True if best is None else best[1]