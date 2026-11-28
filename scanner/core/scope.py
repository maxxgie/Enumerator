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


class ProgramScope:
    """Scope rules attached to a program. Deny always wins."""

    def __init__(self, rules: list[dict] | None = None):
        self.rules = rules or []

    @classmethod
    def from_rules(cls, rules: list[dict]) -> "ProgramScope":
        return cls(rules=rules)

    @staticmethod
    def _domain_match(host: str, pattern: str) -> bool:
        host = host.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            pattern = pattern[2:]
        return host == pattern or host.endswith("." + pattern)

    @staticmethod
    def _ip_match(value: str, pattern: str) -> bool:
        import ipaddress
        try:
            addr = ipaddress.ip_address(value)
            net = ipaddress.ip_network(pattern, strict=False)
            return addr in net
        except ValueError:
            return False

    def _match(self, host: str, rule: dict) -> bool:
        t = (rule.get("target_type") or "domain").lower()
        v = (rule.get("value") or "").strip()
        if t in ("ip", "cidr"):
            return self._ip_match(host, v)
        if t == "api":
            return host.lower().startswith(v.lower())
        return self._domain_match(host, v)

    def is_in_scope(self, host: str) -> bool:
        if not host:
            return False
        for r in self.rules:
            if (r.get("kind") or "allow").lower() == "deny" and self._match(host, r):
                return False
        return any((r.get("kind") or "allow").lower() == "allow"
                   and self._match(host, r) for r in self.rules)

    def enforce(self, host: str) -> None:
        if not self.is_in_scope(host):
            raise ScopeError(
                f"Refusing to touch out-of-scope host: {host!r}. "
                f"Program scope has {len(self.rules)} rule(s).")