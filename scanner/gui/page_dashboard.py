"""Overview dashboard page."""

from __future__ import annotations

from . import service
from .components import cards, charts


def load(db, pid, cfg=None, auth=None) -> dict:
    data = service.overview(db, pid)
    data["charts"] = [
        charts.severity_chart(data.get("severity")),
        charts.provider_chart(data.get("providers")),
        charts.timeline_chart(data.get("timeline") or []),
    ]
    data["cards"] = cards.cards([
        cards.card("Domains", data["stats"].get("domains", 0)),
        cards.card("Subdomains", data["stats"].get("subdomains", 0)),
        cards.card("Findings", data["stats"].get("findings_total", 0)),
        cards.card("Critical/High", data["stats"].get("critical_high", 0)),
        cards.card("Open", data["stats"].get("open_findings", 0)),
    ])
    return data