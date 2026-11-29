"""Small chart-spec builders shared by GUI pages."""

from __future__ import annotations


def donut(labels: list[str], values: list[int], name: str = "chart") -> dict:
    return {"type": "donut", "name": name, "labels": labels, "values": values}


def bars(labels: list[str], values: list[int], name: str = "chart") -> dict:
    return {"type": "bar", "name": name, "labels": labels, "values": values}


def line(labels: list[str], values: list[int], name: str = "chart") -> dict:
    return {"type": "line", "name": name, "labels": labels, "values": values}


def severity_chart(dist: dict | None) -> dict:
    dist = dist or {}
    order = ["critical", "high", "medium", "low", "informational"]
    labels = [k for k in order if k in dist] or list(dist)
    return donut(labels, [int(dist.get(k, 0)) for k in labels], "severity")


def provider_chart(dist: dict | None) -> dict:
    dist = dist or {}
    labels = list(dist)[:10]
    return bars(labels, [int(dist.get(k, 0)) for k in labels], "providers")


def timeline_chart(rows: list[dict], key: str = "created_at") -> dict:
    buckets: dict[str, int] = {}
    for row in rows:
        day = str(row.get(key) or "")[:10] or "unknown"
        buckets[day] = buckets.get(day, 0) + 1
    labels = sorted(buckets)[-30:]
    return line(labels, [buckets[d] for d in labels], "timeline")