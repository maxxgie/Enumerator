"""Findings and remediation workflow page."""

from __future__ import annotations

from . import service


def load(db, pid, cfg=None, auth=None) -> dict:
    return service.findings(db, pid)