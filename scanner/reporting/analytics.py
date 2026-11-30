"""Reporting & analytics (spec 20).

Time-series metrics, aggregates, historical comparisons, and CSV/JSON exports
over the existing raw tables. Aggregation is reproducible: ``aggregate`` reads
only persisted targets/findings/exposures/technologies and writes daily rows, so
any stored ``analytics_*`` row can be recomputed from source data. No ML, no
external BI, no PII — only counts and scores.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

_METRICS = ("assets", "findings", "confirmed", "risk_score")
_SEVERITIES = ["critical", "high", "medium", "low", "informational"]


def _today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


class AnalyticsEngine:
    def __init__(self, db):
        self.db = db

    @classmethod
    def for_program(cls, db, program_id: int) -> "AnalyticsEngine":
        return cls(db)

    # -- aggregation ------------------------------------------------------
    def aggregate(self, program_id: int, date: str | None = None) -> dict:
        """Recompute and store one day's rows from raw tables."""
        date = date or _today()
        targets = self.db.list_targets(program_id, limit=1000000)
        findings = self.db.list_findings(limit=1000000, program_id=program_id)
        confirmed = sum(1 for f in findings
                        if (f.get("status") or "") == "vulnerable")

        from .dashboard import risk_score
        risk = risk_score(self.db, program_id).score

        daily_id = self.db.upsert_analytics_daily(
            program_id, date, assets=len(targets), findings=len(findings),
            confirmed=confirmed, risk_score=risk)

        sev_counts: dict[str, int] = {}
        for f in findings:
            sev = (f.get("severity") or "informational").lower()
            sev_counts[sev] = sev_counts.get(sev, 0) + 1
        for sev in _SEVERITIES:
            self.db.upsert_analytics_severity(
                program_id, date, sev, sev_counts.get(sev, 0))

        tech_counts: dict[str, int] = {}
        asset_ids = {a["id"] for a in self.db.list_network_assets(program_id)}
        for link in self.db.list_tech_assets():
            if link["asset_id"] in asset_ids:
                name = str(link.get("name") or link.get("technology") or "")
                if name:
                    tech_counts[name] = tech_counts.get(name, 0) + 1
        for name, count in tech_counts.items():
            self.db.upsert_analytics_tech(program_id, date, name, count)

        return {"id": daily_id, "program_id": program_id, "date": date,
                "assets": len(targets), "findings": len(findings),
                "confirmed": confirmed, "risk_score": risk}

    # -- queries ----------------------------------------------------------
    def summary(self, program_id: int, start: str | None = None,
                end: str | None = None) -> dict:
        targets = self.db.list_targets(program_id, limit=1000000)
        findings = self.db.list_findings(limit=1000000, program_id=program_id)
        by_type: dict[str, int] = {}
        for t in targets:
            by_type[t["type"]] = by_type.get(t["type"], 0) + 1
        by_sev: dict[str, int] = {}
        by_class: dict[str, int] = {}
        for f in findings:
            sev = (f.get("severity") or "informational").lower()
            by_sev[sev] = by_sev.get(sev, 0) + 1
            cls = str(f.get("class") or f.get("vuln_class") or "unknown")
            by_class[cls] = by_class.get(cls, 0) + 1
        confirmed = sum(1 for f in findings
                        if (f.get("status") or "") == "vulnerable")
        total = len(findings)
        rate = round(100.0 * confirmed / total, 2) if total else 0.0
        mttr = self._mean_time_to_confirm(findings)
        daily = self.db.list_analytics_daily(program_id, start, end)
        return {
            "program_id": program_id, "start": start, "end": end,
            "assets": len(targets), "assets_by_type": by_type,
            "findings": total, "findings_by_severity": by_sev,
            "findings_by_class": by_class,
            "confirmed": confirmed, "confirmation_rate": rate,
            "mean_time_to_confirm_seconds": mttr,
            "tech_adoption": self._tech_adoption(program_id, start, end),
            "risk_trend": [r["risk_score"] for r in daily],
            "daily": daily,
        }

    def _mean_time_to_confirm(self, findings: list[dict]) -> float:
        spans = []
        for f in findings:
            if (f.get("status") or "") != "vulnerable":
                continue
            a = _parse(f.get("created_at"))
            b = _parse(f.get("updated_at"))
            if a and b and b >= a:
                spans.append((b - a).total_seconds())
        return round(sum(spans) / len(spans), 1) if spans else 0.0

    def _tech_adoption(self, program_id: int, start: str | None,
                       end: str | None) -> dict:
        rows = self.db.list_analytics_tech(program_id, start, end)
        latest: dict[str, int] = {}
        for r in rows:
            latest[r["technology"]] = r["count"]
        return latest

    def trend(self, program_id: int, metric: str,
              start: str | None = None, end: str | None = None) -> dict:
        if metric not in _METRICS:
            raise ValueError(
                f"metric must be one of {list(_METRICS)}")
        daily = self.db.list_analytics_daily(program_id, start, end)
        return {"program_id": program_id, "metric": metric,
                "start": start, "end": end,
                "series": [{"date": r["date"], "value": r[metric]}
                           for r in daily]}

    # -- export -----------------------------------------------------------
    def export(self, program_id: int, fmt: str = "json",
               start: str | None = None, end: str | None = None) -> str:
        fmt = (fmt or "json").lower()
        daily = self.db.list_analytics_daily(program_id, start, end)
        tech = self.db.list_analytics_tech(program_id, start, end)
        sev = self.db.list_analytics_severity(program_id, start, end)
        if fmt == "json":
            return json.dumps(
                {"program_id": program_id, "daily": daily, "tech": tech,
                 "severity": sev}, indent=2, default=str)
        if fmt == "csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["date", "assets", "findings", "confirmed",
                        "risk_score"])
            for r in daily:
                w.writerow([r["date"], r["assets"], r["findings"],
                            r["confirmed"], r["risk_score"]])
            w.writerow([])
            w.writerow(["date", "technology", "count"])
            for r in tech:
                w.writerow([r["date"], r["technology"], r["count"]])
            w.writerow([])
            w.writerow(["date", "severity", "count"])
            for r in sev:
                w.writerow([r["date"], r["severity"], r["count"]])
            return out.getvalue()
        raise ValueError("fmt must be 'json' or 'csv'")