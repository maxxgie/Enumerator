"""Prometheus exposition of persistent platform state.

``scanner.core.metrics.Metrics`` covers per-scan-run counters served
by the API's ``/metrics`` route alongside in-process telemetry. This
module renders the durable side — task queue, registered workers,
findings by severity/status, hypotheses, evidence-chain integrity,
and crawl storage — so a single scrape shows both process activity
and stored state. Every section is guarded: a failing query omits
that series instead of failing the scrape.
"""

from __future__ import annotations

from collections import Counter

from ...core.db import Database

__all__ = ["collect_db_metrics", "render_db_metrics"]


def _escape_label(value: object) -> str:
    return (str(value).replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", "\\n"))


def _line(name: str, labels: dict, value) -> str:
    if labels:
        rendered = ",".join(
            f'{k}="{_escape_label(v)}"' for k, v in sorted(labels.items()))
        return f"{name}{{{rendered}}} {value}"
    return f"{name} {value}"


def collect_db_metrics(db: Database) -> dict[str, float]:
    """Flat ``{metric{labels}: value}`` mapping of DB-backed gauges."""
    out: dict[str, float] = {}

    def put(name, labels, value):
        key = name
        if labels:
            rendered = ",".join(
                f'{k}="{_escape_label(v)}"'
                for k, v in sorted(labels.items()))
            key = f"{name}{{{rendered}}}"
        out[key] = float(value)

    try:
        for status, count in db.task_stats().items():
            put("enumerator_tasks", {"status": status}, count)
    except Exception:
        pass

    try:
        workers = db.list_workers()
        put("enumerator_workers", {}, len(workers))
        by_status = Counter(w.get("status") or "unknown" for w in workers)
        for status, count in by_status.items():
            put("enumerator_workers_by_status", {"status": status}, count)
    except Exception:
        pass

    try:
        from sqlalchemy import func, select

        from ...core.db import CrawlUrl, Finding, Scan, SecurityHypothesis

        with db.session() as session:
            put("enumerator_scans", {},
                session.execute(select(func.count()).select_from(Scan))
                .scalar() or 0)
            for severity, status, count in session.execute(
                    select(Finding.severity, Finding.status,
                           func.count())
                    .group_by(Finding.severity, Finding.status)):
                put("enumerator_findings",
                    {"severity": severity or "unknown",
                     "status": status or "unknown"}, count)
            for status, count in session.execute(
                    select(SecurityHypothesis.status, func.count())
                    .group_by(SecurityHypothesis.status)):
                put("enumerator_hypotheses",
                    {"status": status or "unknown"}, count)
            put("enumerator_crawl_urls", {},
                session.execute(select(func.count()).select_from(CrawlUrl))
                .scalar() or 0)
            put("enumerator_crawl_body_bytes", {},
                session.execute(select(func.coalesce(
                    func.sum(CrawlUrl.body_size), 0))).scalar() or 0)
    except Exception:
        pass

    try:
        from ..vuln.evidence import EvidenceStore

        report = EvidenceStore(db, 0).verify_chain()
        put("enumerator_evidence_chain_length", {}, report["length"])
        put("enumerator_evidence_chain_ok", {}, 1 if report["ok"] else 0)
    except Exception:
        pass

    return out


def render_db_metrics(db: Database) -> str:
    """Render :func:`collect_db_metrics` in Prometheus text format."""
    metrics = collect_db_metrics(db)
    lines = [
        "# HELP enumerator_tasks Queued/running/completed distributed tasks by status.",
        "# TYPE enumerator_tasks gauge",
    ]
    emitted_types: set[str] = set()
    body = []
    for key in sorted(metrics):
        name = key.split("{", 1)[0]
        if name not in emitted_types and name != "enumerator_tasks":
            body.append(f"# TYPE {name} gauge")
            emitted_types.add(name)
        body.append(f"{key} {metrics[key]:g}")
    return "\n".join(lines + body) + "\n"
