"""Bridge monitoring deltas into the research platform.

``DeltaReporter``/``FindingRegressionTracker`` work on plain scan dicts and
the standalone ``MonitoringEngine`` keeps its own in-memory history. This
module feeds the same delta machinery with real ``Database`` findings
grouped by scan, then turns the result into research actions:

- endpoints with new/changed findings get their stored profile rebuilt and
  hypotheses regenerated (``ApplicationUnderstandingEngine`` +
  ``generate_hypotheses``), so monitoring changes refresh the research
  queue instead of only sending notifications;
- findings that re-appear after being absent in the previous scan (i.e.
  regressions) become high-priority recommendations plus learning records;
- resolved findings are recorded as learning history.

Persistence goes only through existing tables (hypotheses,
recommendations, learning records). No target contact, no new tables.
Hypothesis statuses are never auto-closed here; regeneration upserts
priority/signals for the affected endpoints only.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ...core.db import Database
from .engine import DeltaReporter, FindingRegressionTracker


def finding_to_monitor_dict(finding: dict) -> dict:
    """Map a ``Database.list_findings`` row to the monitor delta shape."""
    return {
        "id": finding.get("id"),
        "type": finding.get("class") or finding.get("title") or "finding",
        "endpoint": finding.get("target") or finding.get("subdomain") or "",
        "parameter": "",
        "payload": "",
        "severity": finding.get("severity") or "informational",
        "status": finding.get("status") or "",
        "evidence": finding.get("evidence") or "",
        "confidence": finding.get("confidence") or "",
    }


@dataclass
class MonitoringBridge:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "MonitoringBridge":
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    # -- gathering ---------------------------------------------------------
    def scans_with_findings(self, limit: int = 5000) -> list[tuple[int, list[dict]]]:
        """Findings grouped by scan, latest scan first."""
        rows = self.db.list_findings(limit=limit, program_id=self.program_id)
        grouped: dict[int, list[dict]] = {}
        order: list[int] = []
        for row in rows:  # list_findings is newest-first
            scan_id = row.get("scan_id")
            if scan_id is None:
                continue
            if scan_id not in grouped:
                grouped[scan_id] = []
                order.append(scan_id)
            grouped[scan_id].append(finding_to_monitor_dict(row))
        return [(scan_id, grouped[scan_id]) for scan_id in order]

    def _reporter(self) -> DeltaReporter:
        return DeltaReporter(FindingRegressionTracker(None))

    # -- delta -------------------------------------------------------------
    def delta_latest(self) -> dict:
        """Run-over-run delta between the two latest scans with findings."""
        scans = self.scans_with_findings()
        if not scans:
            return {"available": False, "reason": "no findings recorded"}
        current_id, current = scans[0]
        previous_id, previous = scans[1] if len(scans) > 1 else (None, [])
        reporter = self._reporter()
        delta = reporter.compare_scans(
            {"scan_id": str(current_id), "findings": current},
            {"scan_id": str(previous_id), "findings": previous}
            if previous_id is not None else None)
        return {
            "available": True,
            "scan_id": delta.scan_id,
            "previous_scan_id": delta.previous_scan_id,
            "new": delta.new_findings,
            "resolved": delta.resolved_findings,
            "changed": delta.changed_findings,
            "unchanged_count": len(delta.unchanged_findings),
            "summary": delta.summary,
            "report": reporter.generate_report(delta),
        }

    def regressions(self, delta: dict) -> list[dict]:
        """New findings that also appeared in some earlier scan.

        A finding absent from the previous scan but present in an older
        one re-appeared: that is a regression, not a first occurrence.
        """
        scans = self.scans_with_findings()
        if len(scans) <= 2:
            return []
        reporter = self._reporter()
        earlier_hashes = set()
        for _scan_id, findings in scans[2:]:
            for f in findings:
                earlier_hashes.add(reporter.tracker._hash_finding(f))
        return [f for f in delta.get("new") or []
                if reporter.tracker._hash_finding(f) in earlier_hashes]

    # -- research actions --------------------------------------------------
    def refresh_hypotheses(self, delta: dict, record: bool = True) -> dict:
        """Rebuild profiles + hypotheses for endpoints touched by the delta."""
        from ..vuln.application_understanding import ApplicationUnderstandingEngine
        from ..vuln.hypotheses import generate_hypotheses

        endpoints = []
        seen = set()
        for f in delta.get("new") or []:
            ep = f.get("endpoint") or ""
            if ep and ep not in seen:
                seen.add(ep)
                endpoints.append(ep)
        for pair in delta.get("changed") or []:
            ep = (pair.get("current") or {}).get("endpoint") or ""
            if ep and ep not in seen:
                seen.add(ep)
                endpoints.append(ep)
        if not endpoints:
            return {"endpoints": 0, "hypotheses": 0, "skipped": 0}
        engine = ApplicationUnderstandingEngine.for_program(
            self.db, self.program_id, self.cfg)
        adjustments = self.db.learning_adjustments(self.program_id)
        written = skipped = 0
        rebuilt = False
        for url in endpoints:
            profile = engine.profile_for_url(url)
            if not profile and not rebuilt:
                rebuilt = True
                try:
                    engine.build_profiles()
                except Exception:
                    pass
                profile = engine.profile_for_url(url)
            if not profile:
                skipped += 1
                continue
            if not record:
                written += len(generate_hypotheses(profile))
                continue
            for hyp in generate_hypotheses(profile):
                self.db.add_hypothesis(
                    self.program_id, profile["url"], hyp["category"],
                    hyp["statement"], rationale=hyp["rationale"],
                    suggested_validation=hyp["suggested_validation"],
                    priority=hyp["priority"] + int(
                        adjustments.get(hyp["category"], 0)),
                    signals=hyp["signals"], profile_id=profile.get("id"))
                written += 1
        return {"endpoints": len(endpoints), "hypotheses": written,
                "skipped": skipped}

    def apply(self, record: bool = True) -> dict:
        """Compute the latest delta and persist its research side effects."""
        delta = self.delta_latest()
        if not delta.get("available"):
            return {"available": False, "reason": delta.get("reason"),
                    "regressions": 0, "recommendations": 0,
                    "refreshed": {"endpoints": 0, "hypotheses": 0,
                                  "skipped": 0}}
        regs = self.regressions(delta)
        recommendations = 0
        if record:
            for f in regs:
                self.db.add_recommendation(
                    self.program_id, "finding_regression",
                    f"{f.get('type')}@{f.get('endpoint')}",
                    "Regression: a previously resolved finding re-appeared "
                    "in the latest scan; re-validate and root-cause.",
                    rationale=(f"severity={f.get('severity')} "
                               f"scan={delta.get('scan_id')}"),
                    priority=90)
                recommendations += 1
                self.db.record_learning(
                    self.program_id, f"monitoring:{f.get('type')}",
                    "regressed", delta=0,
                    detail=f"{f.get('endpoint')} scan={delta.get('scan_id')}")
            for f in delta.get("resolved") or []:
                self.db.record_learning(
                    self.program_id, f"monitoring:{f.get('type')}",
                    "resolved", delta=0,
                    detail=f"{f.get('endpoint')} scan={delta.get('scan_id')}")
        refreshed = self.refresh_hypotheses(delta, record=record)
        return {
            "available": True,
            "scan_id": delta.get("scan_id"),
            "previous_scan_id": delta.get("previous_scan_id"),
            "summary": delta.get("summary"),
            "report": delta.get("report"),
            "regressions": len(regs),
            "regression_findings": regs,
            "recommendations": recommendations,
            "refreshed": refreshed,
        }


__all__ = ["MonitoringBridge", "finding_to_monitor_dict"]
