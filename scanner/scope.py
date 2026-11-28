"""Scope enforcement — hard-fail if a host is out of scope."""

from __future__ import annotations

from dataclasses import dataclass


class ScopeError(Exception):
    """Raised when an operation would touch an out-of-scope host."""


@dataclass
class Scope:
    allow: list[str]
    exclude: list[str]

    @classmethod
    def from_config(cls, cfg: dict) -> "Scope":
        scope = cfg.get("scope", {}) or {}
        allow = [d.strip().lower().rstrip(".") for d in scope.get("allow", []) if d and d.strip()]
        exclude = [d.strip().lower() for d in scope.get("exclude", []) if d and d.strip()]
        return cls(allow=allow, exclude=exclude)

    def _matches(self, host: str, pattern: str) -> bool:
        host = host.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")
        return host == pattern or host.endswith("." + pattern)

    def is_in_scope(self, host: str) -> bool:
        if not host:
            return False
        for ex in self.exclude:
            if self._matches(host, ex):
                return False
        if not self.allow:
            return False
        return any(self._matches(host, a) for a in self.allow)

    def enforce(self, host: str) -> None:
        if not self.is_in_scope(host):
            raise ScopeError(
                f"Refusing to touch out-of-scope host: {host!r}. "
                f"Allowed roots: {self.allow}. Add it to scope.allow in config.yaml to proceed."
            )