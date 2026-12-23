"""Scope enforcement — hard-fail if a host is out of scope."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import urlparse


class ScopeError(Exception):
    """Raised when an operation would touch an out-of-scope host."""


def host_of(value: str) -> str:
    """Extract the bare hostname from a URL, ``host:port/path``, or bare host.

    Accepts forms such as ``https://API.Example.com:8443/v1?x=1``,
    ``example.com/v1``, ``example.com:8080`` and ``example.com`` and returns
    ``api.example.com`` / ``example.com`` (lowercase, no trailing dot).
    Returns ``""`` for empty or path-only values. Userinfo is discarded via
    URL parsing, so ``https://example.com@evil.net/`` yields ``evil.net``.
    """
    v = (value or "").strip()
    if not v or v.startswith("/"):
        return ""
    if "://" in v:
        host = urlparse(v).hostname or ""
    else:
        host = urlparse(f"//{v}").hostname or ""
        if not host:
            host = v.split("/")[0].split(":")[0]
    return host.lower().rstrip(".")


def path_of(value: str) -> str:
    """Extract the path from a URL or ``host/path`` form (``"/"`` if none)."""
    v = (value or "").strip()
    if "://" in v:
        return urlparse(v).path or "/"
    _, sep, rest = v.partition("/")
    if not sep:
        return "/"
    return "/" + rest.split("?", 1)[0].split("#", 1)[0]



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
        host = host_of(host)
        pat = (pattern or "").strip().lower().rstrip(".")
        if pat.startswith("*."):
            base = host_of(pat[2:])
            return bool(base) and host != base and host.endswith("." + base)
        if "://" in pat or "/" in pat or ":" in pat:
            pat = host_of(pat)
        return bool(host) and bool(pat) and (
            host == pat or host.endswith("." + pat))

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
        host_n = host_of(host)
        pat = (pattern or "").strip().lower().rstrip(".")
        pat = pat.removeprefix("*.")
        base = host_of(pat)
        return bool(host_n) and bool(base) and (
            host_n == base or host_n.endswith("." + base))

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
        if not self.rules:
            return True  # no scope rules configured: allow all targets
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


def resolve_scope(rules: list[dict] | None = None, cfg: dict | None = None,
                  explicit=None):
    """Resolve the effective scope for a program-scoped engine.

    Precedence: an explicitly supplied scope (e.g. the workflow context's
    ``Scope`` built from config) wins, then stored per-program DB rules,
    then a ``scope:`` block in the supplied config dict. With none of
    these the result is an empty ``Scope`` (deny-all), preserving the
    previous fail-closed behaviour for callers that pass neither
    rules nor config.
    """
    if explicit is not None:
        return explicit
    if rules:
        return ProgramScope.from_rules(list(rules))
    if isinstance(cfg, dict):
        block = cfg.get("scope")
        if isinstance(block, dict) and (block.get("allow") or block.get("exclude")):
            return Scope.from_config(cfg)
    # Fail closed: no rules and no config scope block means deny everything.
    return Scope(allow=[], exclude=[])