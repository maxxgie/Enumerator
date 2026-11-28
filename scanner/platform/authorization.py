"""Authorization and rules-of-engagement gate.

Production use requires an explicit, expiring authorization record. The gate is
fail-closed: if ``require_authorization`` is enabled and no valid authorization
covers the root/action, the scan is refused.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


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
            return datetime.fromisoformat(self.expires) < datetime.now(timezone.utc)
        except Exception:  # noqa: BLE001
            return True

    def covers(self, root: str, action: str = "scan") -> bool:
        if self._expired():
            return False
        if action not in self.actions:
            return False
        r = root.lower().strip().rstrip(".")
        return any(r == a.lower().strip().rstrip(".") or
                   r.endswith("." + a.lower().strip().rstrip("."))
                   for a in self.roots)

    @classmethod
    def from_config(cls, cfg: dict) -> "Authorization | None":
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