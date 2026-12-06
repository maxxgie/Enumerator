"""Scope enforcement — hard-fail if a host is out of scope."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when an operation would touch an out-of-scope host."""


@dataclass
class Scope:
    allow: list[str]
    exclude: list[str]

    @classmethod
    def from_config(cls, cfg: dict) -> Scope:
        scope = cfg.get("scope", {}) or {}
        allow = [d.strip().lower().rstrip(".") for d in scope.get("allow", []) if d and d.strip()]
        exclude = [d.strip().lower() for d in scope.get("exclude", []) if d and d.strip()]
        return cls(allow=allow, exclude=exclude)

    def _matches(self, host: str, pattern: str) -> bool:
        host = host.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")
        return host == pattern or host.endswith("." + pattern)

    @property
    def rules(self) -> list[dict]:
        """Rule-dict view so engines that read ``scope.rules`` work with a
        plain ``Scope`` (``ProgramScope`` exposes the same shape natively)."""
        out = [{"kind": "allow", "target_type": "domain", "value": a}
               for a in self.allow]
        out += [{"kind": "deny", "target_type": "domain", "value": e}
                for e in self.exclude]
        return out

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
    def from_rules(cls, rules: list[dict]) -> ProgramScope:
        return cls(rules=rules)

    @staticmethod
    def _domain_match(host: str, pattern: str) -> bool:
        host = host.lower().rstrip(".")
        pattern = pattern.lower().rstrip(".")
        pattern = pattern.removeprefix("*.")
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

    @staticmethod
    def _api_parts(value: str) -> tuple[str, str, str]:
        """Return ``(method, host, path)`` for an API scope or request value."""
        value = (value or "").strip()
        method = ""
        if " " in value:
            head, rest = value.split(" ", 1)
            if head.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE",
                                "HEAD", "OPTIONS", "TRACE"}:
                method = head.upper()
                value = rest.strip()
        if "://" in value:
            parsed = urlparse(value)
            return method, (parsed.netloc or "").lower(), parsed.path or "/"
        if value.startswith("/"):
            return method, "", value
        host, sep, path = value.partition("/")
        return method, host.lower(), ("/" + path) if sep else "/"

    @classmethod
    def _api_match(cls, value: str, pattern: str) -> bool:
        req_method, req_host, req_path = cls._api_parts(value)
        rule_method, rule_host, rule_path = cls._api_parts(pattern)
        if rule_method and req_method != rule_method:
            return False
        if rule_host and req_host != rule_host:
            return False
        if not rule_path:
            rule_path = "/"
        if fnmatchcase(req_path, rule_path):
            return True
        base = rule_path.rstrip("*").rstrip("/")
        return bool(base) and (req_path == base or req_path.startswith(base + "/"))

    def _match(self, host: str, rule: dict) -> bool:
        t = (rule.get("target_type") or "domain").lower()
        v = (rule.get("value") or "").strip()
        if t in ("ip", "cidr"):
            return self._ip_match(host, v)
        if t == "api":
            return self._api_match(host, v)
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