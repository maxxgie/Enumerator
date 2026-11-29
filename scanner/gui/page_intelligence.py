"""DNS, network, email, and technology intelligence page."""

from __future__ import annotations

from . import service


def load(db, pid, cfg=None, auth=None) -> dict:
    return {
        "dns": service.dns_intel(db, pid),
        "network": service.network_intel(db, pid),
        "email": service.email_intel(db, pid),
        "technologies": service.technologies(db, pid),
    }