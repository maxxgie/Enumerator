"""SLA aging over the finding lifecycle.

Findings already carry ``due_at``/``sla_state`` (see
``scanner.risk.findings.FindingWorkflow``), but nothing assigns due
dates or reports age systematically. This engine layers severity
policy on top: default remediation windows per severity, optional
due-date assignment for findings that lack one, SLA state refresh,
and a breach/aging report with deduped recommendations for breached
findings. Closed/fixed/verified, false-positive-confirmed, and
risk-accepted findings are excluded from aging.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from ...core.db import Database, Finding
from ...risk.findings import FindingWorkflow

__all__ = ["DEFAULT_SLA_POLICY", "SlaAgingEngine"]

DEFAULT_SLA_POLICY: dict[str, int] = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "informational": 365,
}

_CLOSED_STATES = {"fixed", "verified", "closed"}


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        parsed = datetime.fromisoformat(ts)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


class SlaAgingEngine:
    def __init__(self, db: Database, program_id: int,
                 cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        self.workflow = FindingWorkflow(db)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> SlaAgingEngine:
        return cls(db, program_id, cfg)

    def policy(self) -> dict[str, int]:
        merged = dict(DEFAULT_SLA_POLICY)
        overrides = self.cfg.get("sla_days") or {}
        if isinstance(overrides, dict):
            for severity, days in overrides.items():
                try:
                    merged[str(severity).lower()] = max(0, int(days))
                except (TypeError, ValueError):
                    continue
        return merged

    def _open_findings(self) -> list[dict]:
        from sqlalchemy import select

        with self.db.session() as session:
            ids = session.execute(
                select(Finding.id)
                .where(Finding.program_id == self.program_id)
                .order_by(Finding.id)).scalars().all()
        findings = []
        for finding_id in ids:
            row = self.workflow.get(finding_id)
            if row["workflow_status"] in _CLOSED_STATES:
                continue
            if row.get("fp_confirmed") or row.get("risk_accepted"):
                continue
            findings.append(row)
        return findings

    def apply_default_due_dates(self) -> list[dict]:
        """Assign severity-policy due dates to findings lacking one."""
        policy = self.policy()
        assigned = []
        for row in self._open_findings():
            if row.get("due_at"):
                continue
            severity = (row.get("severity") or "").lower()
            days = policy.get(severity, policy.get("informational", 365))
            created = _parse(row.get("created_at")) or datetime.now(UTC)
            due = created + timedelta(days=days)
            self.workflow.set_due(row["id"], due.isoformat(),
                                  actor="sla-aging")
            assigned.append({"id": row["id"], "severity": severity,
                             "due_at": due.isoformat()})
        return assigned

    def aging_report(self) -> dict:
        now = datetime.now(UTC)
        policy = self.policy()
        by_severity: dict[str, dict] = {}
        breached = []
        for row in self._open_findings():
            severity = (row.get("severity") or "informational").lower()
            bucket = by_severity.setdefault(severity, {
                "total": 0, "breached": 0, "due_soon": 0, "ok": 0,
                "no_due": 0, "oldest_age_days": 0.0})
            bucket["total"] += 1
            state = row.get("sla_state") or "ok"
            if not row.get("due_at"):
                bucket["no_due"] += 1
            elif state in bucket:
                bucket[state] += 1
            created = _parse(row.get("created_at"))
            if created:
                age = round((now - created).total_seconds() / 86400, 1)
                bucket["oldest_age_days"] = max(
                    bucket["oldest_age_days"], age)
            if state == "breached":
                breached.append({
                    "id": row["id"],
                    "class": row.get("vuln_class") or row.get("class"),
                    "target": row.get("target") or row.get("subdomain"),
                    "severity": severity,
                    "due_at": row.get("due_at"),
                    "age_days": bucket["oldest_age_days"],
                    "escalated": bool(row.get("escalated"))})
        escalate_candidates = [
            b for b in breached
            if not b["escalated"] and b["severity"] in ("critical", "high")]
        totals = {
            "open": sum(b["total"] for b in by_severity.values()),
            "breached": sum(b["breached"] for b in by_severity.values()),
            "due_soon": sum(b["due_soon"] for b in by_severity.values()),
            "no_due": sum(b["no_due"] for b in by_severity.values()),
        }
        return {"program_id": self.program_id,
                "policy_days": policy,
                "by_severity": by_severity,
                "totals": totals,
                "breached": breached,
                "escalate_candidates": escalate_candidates}

    def apply(self, record: bool = True,
              assign_due: bool = False) -> dict:
        assigned = self.apply_default_due_dates() if assign_due else []
        flagged = self.workflow.refresh_sla()
        report = self.aging_report()
        recommendations = 0
        if record:
            for breach in report["breached"]:
                priority = 90 if breach["severity"] == "critical" else 75
                self.db.add_recommendation(
                    self.program_id, "sla_breach",
                    f"finding:{breach['id']}",
                    f"SLA breached: {breach['class']} "
                    f"(due {breach['due_at']})",
                    rationale=("Finding is past its remediation due "
                               "date; escalate or remediate."),
                    priority=priority)
                recommendations += 1
        return {"assigned_due": assigned,
                "sla_state_changes": len(flagged),
                "recommendations": recommendations,
                "report": report}
