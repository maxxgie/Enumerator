"""Settings, integrations, and RBAC page."""

from __future__ import annotations

from . import service


def load(db, pid, cfg=None, auth=None) -> dict:
    data = service.settings(db, cfg)
    data["integrations"] = service.integrations(db, pid, cfg)
    data["users"] = service.users(db, auth)
    return data