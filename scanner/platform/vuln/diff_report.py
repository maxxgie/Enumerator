"""Run-over-run diff reports over stored scans.

Builds on :class:`scanner.platform.monitoring.bridge.MonitoringBridge`
(the delta/regression computation) and renders a stable, structured
report of what changed between the two latest scans with findings:
new, resolved, changed, and regressed findings. Read-only — the
bridge's write side effects (recommendations, hypothesis refresh)
stay in ``MonitoringBridge.apply``.
"""

from __future__ import annotations

from datetime import UTC, datetime

from ...core.db import Database
from ..monitoring.bridge import MonitoringBridge

__all__ = ["DiffReportEngine", "render_diff_markdown"]


def _label(finding: dict) -> str:
    kind = (finding.get("type") or finding.get("class")
            or finding.get("vuln_class") or "unknown")
    endpoint = (finding.get("endpoint") or finding.get("target")
                or finding.get("subdomain") or "")
    severity = finding.get("severity") or ""
    text = f"{kind}@{endpoint}" if endpoint else str(kind)
    return f"{text} ({severity})" if severity else text


def render_diff_markdown(report: dict) -> str:
    lines = [
        "# Run-over-run diff report",
        "",
        f"- Generated: {report.get('generated_at')}",
        (f"- Scan: {report.get('scan_id')} "
         f"(previous: {report.get('previous_scan_id')})"),
        f"- Summary: {report.get('summary')}",
        "",
    ]
    for title, key in (("New findings", "new"),
                       ("Resolved findings", "resolved"),
                       ("Changed findings", "changed"),
                       ("Regressions", "regressions")):
        items = report.get(key) or []
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        if not items:
            lines.append("- none")
        for finding in items:
            detail = ""
            if key == "changed":
                detail = (f" — was {finding.get('previous_severity')} "
                          f"-> {finding.get('severity')}")
            lines.append(f"- {_label(finding)}{detail}")
        lines.append("")
    lines.append(f"Unchanged: {report.get('unchanged_count', 0)}")
    return "\n".join(lines) + "\n"


class DiffReportEngine:
    def __init__(self, db: Database, program_id: int,
                 cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> DiffReportEngine:
        return cls(db, program_id, cfg)

    def report(self) -> dict:
        bridge = MonitoringBridge.for_program(
            self.db, self.program_id, self.cfg)
        delta = bridge.delta_latest()
        generated_at = datetime.now(UTC).isoformat()
        if not delta.get("available"):
            return {"available": False,
                    "reason": delta.get("reason") or "no delta",
                    "generated_at": generated_at}
        regressions = bridge.regressions(delta)
        scans = bridge.scans_with_findings()
        out = {
            "available": True,
            "generated_at": generated_at,
            "scan_id": delta["scan_id"],
            "previous_scan_id": delta["previous_scan_id"],
            "summary": delta["summary"],
            "new": delta["new"],
            "resolved": delta["resolved"],
            "changed": delta["changed"],
            "regressions": regressions,
            "unchanged_count": delta["unchanged_count"],
            "scan_finding_counts": {
                str(scan_id): len(findings)
                for scan_id, findings in scans[:5]},
            "narrative_report": delta.get("report"),
        }
        out["markdown"] = render_diff_markdown(out)
        return out
