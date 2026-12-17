"""Authorization and rules-of-engagement gate.

Production use requires an explicit, expiring authorization record. The gate is
fail-closed: if ``require_authorization`` is enabled and no valid authorization
covers the root/action, the scan is refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.scope import host_of, path_of


class AuthorizationError(PermissionError):
    pass


@dataclass
class Authorization:
    program: str
    roots: list[str]
    actions: set[str]
    expires: str | None = None
    max_depth: int = 5

    def _expired(self) -> bool:
        if not self.expires:
            return False
        try:
            return datetime.fromisoformat(self.expires) < datetime.now(UTC)
        except Exception:
            return True

    def covers(self, root: str, action: str = "scan") -> bool:
        if self._expired():
            return False
        if action not in self.actions:
            return False
        r_host = host_of(root)
        if not r_host:
            return False
        r_path = path_of(root)
        # Enforce max_depth: count path segments beyond the root host.
        depth = len([s for s in r_path.split("/") if s])
        if depth > self.max_depth:
            return False
        for a in self.roots:
            a_host = host_of(a)
            if not a_host:
                continue
            if r_host != a_host and not r_host.endswith("." + a_host):
                continue
            a_path = path_of(a)
            if a_path in ("", "/"):
                return True
            base = a_path.rstrip("/")
            if base and (r_path == base or r_path.startswith(base + "/")):
                return True
        return False

    @classmethod
    def from_config(cls, cfg: dict) -> Authorization | None:
        auth = (cfg or {}).get("authorization") or {}
        roots = auth.get("roots") or []
        if not roots:
            return None
        return cls(
            program=auth.get("program", "unspecified"),
            roots=list(roots),
            actions=set(auth.get("actions") or ["scan"]),
            expires=auth.get("expires"),
            max_depth=int(auth.get("max_depth", 5)),
        )


def enforce(root: str, cfg: dict, action: str = "scan",
            authorized_flag: bool = False) -> Authorization:
    """Fail-closed authorization check. Raises AuthorizationError on refusal."""
    settings = (cfg or {}).get("settings") or {}
    require = bool(settings.get("require_authorization", False))
    auth = Authorization.from_config(cfg)
    if not require and not authorized_flag:
        return auth  # type: ignore[return-value]
    if auth is None:
        raise AuthorizationError(
            "require_authorization is enabled but no authorization.roots configured")
    if not auth.covers(root, action):
        raise AuthorizationError(
            f"root '{root}' action '{action}' not covered by program "
            f"'{auth.program}' (roots={auth.roots}, expires={auth.expires})")
    return auth


def enforce_user(root: str, cfg: dict, identity: Any, action: str = "scan") -> Authorization:
    """Fail-closed authorization check including user-level RBAC.

    Combines config-level authorization (roots/expiry/actions) with the
    authenticated identity's role/permissions. Raises AuthorizationError on
    refusal at either layer.
    """
    auth = enforce(root, cfg, action=action, authorized_flag=True)

    # User-level RBAC check: require the identity's role to permit the action.
    role = getattr(identity, "role", None) or getattr(identity, "get", lambda *_: None)("role")
    if role is None:
        raise AuthorizationError("identity has no role; authorization refused")
    try:
        from .auth import ROLES
        grants = set(ROLES.get(role, set()))
        if "*" not in grants and action not in grants:
            raise AuthorizationError(
                f"role '{role}' not permitted for action '{action}' on root '{root}'")
    except AuthorizationError:
        raise
    except Exception:
        # If the RBAC layer cannot be evaluated, fail closed.
        raise AuthorizationError("could not evaluate user-level authorization; refusing")
    return auth