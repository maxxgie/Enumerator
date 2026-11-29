"""Targets and scope page."""

from __future__ import annotations

from . import service


def load(db, pid, cfg=None, auth=None) -> dict:
    return service.targets(db, pid)