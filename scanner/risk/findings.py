"""Finding management — full vulnerability lifecycle workflow.

States: new -> reviewing -> confirmed -> assigned -> fixed -> verified -> closed.
Provides assignment, comments (internal/external), remediation tracking, severity
changes, and an immutable event timeline. All actions are persisted via the ORM.
"""

from __future__ import annotations

import json

from sqlalchemy import select

from ..core.db import Finding, FindingComment, FindingEvent, _now

# Allowed forward/backward transitions for the lifecycle state machine.
TRANSITIONS: dict[str, set[str]] = {
    "new": {"reviewing", "closed"},
    "reviewing": {"confirmed", "new", "closed"},
    "confirmed": {"assigned", "reviewing", "closed"},
    "assigned": {"in_progress", "fixed", "confirmed", "closed"},
    "in_progress": {"fixed", "assigned", "closed"},
    "fixed": {"verified", "assigned", "closed"},
    "verified": {"closed", "fixed"},
    "closed": {"new"},
}

VALID_STATES = set(TRANSITIONS)
SEVERITIES = {"informational", "low", "medium", "high", "critical"}


class WorkflowError(Exception):
    """Raised on an invalid lifecycle transition or unknown finding."""


class FindingWorkflow:
    def __init__(self, db):
        self.db = db

    def _get(self, s, finding_id: int) -> Finding:
        f = s.get(Finding, finding_id)
        if not f:
            raise WorkflowError(f"finding {finding_id} not found")
        return f

    def _event(self, s, finding_id: int, event: str, detail: str, actor: str) -> None:
        s.add(FindingEvent(finding_id=finding_id, event=event, detail=detail,
                           actor=actor, created_at=_now()))

    def transition(self, finding_id: int, target: str, actor: str = "system",
                   note: str = "") -> dict:
        if target not in VALID_STATES:
            raise WorkflowError(f"unknown state {target!r}")
        with self.db.session() as s:
            f = self._get(s, finding_id)
            if target not in TRANSITIONS.get(f.workflow_status, set()):
                raise WorkflowError(
                    f"invalid transition {f.workflow_status!r} -> {target!r}")
            old = f.workflow_status
            f.workflow_status = target
            f.updated_at = _now()
            self._event(s, finding_id, "transition", f"{old}->{target}: {note}", actor)
            s.commit()
            return self.get(finding_id)

    def assign(self, finding_id: int, assignee: str, actor: str = "system",
               team: str | None = None) -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.assignee = assignee
            if team is not None:
                f.team = team
            if f.workflow_status in ("new", "reviewing", "confirmed"):
                f.workflow_status = "assigned"
            f.updated_at = _now()
            self._event(s, finding_id, "assigned",
                        f"assigned to {assignee}" + (f" (team {team})" if team else ""), actor)
            s.commit()
            return self.get(finding_id)

    def set_severity(self, finding_id: int, severity: str, actor: str = "system",
                     reason: str = "") -> dict:
        if severity not in SEVERITIES:
            raise WorkflowError(f"invalid severity {severity!r}")
        with self.db.session() as s:
            f = self._get(s, finding_id)
            old = f.severity
            f.severity = severity
            f.updated_at = _now()
            self._event(s, finding_id, "severity_change",
                        f"{old}->{severity}: {reason}", actor)
            s.commit()
            return self.get(finding_id)

    def set_remediation(self, finding_id: int, text: str, actor: str = "system") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.remediation = text
            f.updated_at = _now()
            self._event(s, finding_id, "remediation", text[:500], actor)
            s.commit()
            return self.get(finding_id)

    def comment(self, finding_id: int, author: str, body: str,
                internal: bool = True) -> dict:
        with self.db.session() as s:
            self._get(s, finding_id)
            c = FindingComment(finding_id=finding_id, author=author, body=body,
                               internal=internal, created_at=_now())
            s.add(c)
            self._event(s, finding_id, "comment",
                        f"{author}: {body[:200]}", author)
            s.commit()
            return {"id": c.id, "author": author, "body": body, "internal": internal}

    def timeline(self, finding_id: int) -> list[dict]:
        with self.db.session() as s:
            self._get(s, finding_id)
            rows = s.execute(select(FindingEvent).where(
                FindingEvent.finding_id == finding_id)
                .order_by(FindingEvent.id)).scalars().all()
            return [{"event": r.event, "detail": r.detail, "actor": r.actor,
                     "created_at": r.created_at} for r in rows]

    def comments(self, finding_id: int) -> list[dict]:
        with self.db.session() as s:
            rows = s.execute(select(FindingComment).where(
                FindingComment.finding_id == finding_id)
                .order_by(FindingComment.id)).scalars().all()
            return [{"id": r.id, "author": r.author, "body": r.body,
                     "internal": r.internal, "created_at": r.created_at} for r in rows]

    def get(self, finding_id: int) -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            return {"id": f.id, "subdomain": f.subdomain, "service": f.service,
                    "target": f.target, "status": f.status, "severity": f.severity,
                    "title": f.title, "class": f.vuln_class, "cvss": f.cvss,
                    "cwe": f.cwe, "duplicate_of": f.duplicate_of,
                    "asset_id": f.asset_id,
                    "workflow_status": f.workflow_status, "assignee": f.assignee,
                    "team": f.team, "remediation": f.remediation,
                    "due_at": f.due_at, "sla_state": f.sla_state,
                    "escalated": f.escalated, "risk_accepted": f.risk_accepted,
                    "approved_by": f.approved_by, "fp_confirmed": f.fp_confirmed,
                    "created_at": f.created_at, "updated_at": f.updated_at}

    # ---- SLA / due dates / escalation ----
    def set_due(self, finding_id: int, due_at: str, actor: str = "system") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.due_at = due_at
            f.sla_state = self._sla_state(due_at)
            f.updated_at = _now()
            self._event(s, finding_id, "due_set", f"due {due_at}", actor)
            s.commit()
            return self.get(finding_id)

    @staticmethod
    def _sla_state(due_at: str | None) -> str:
        if not due_at:
            return "ok"
        from datetime import datetime, timezone
        try:
            due = datetime.fromisoformat(due_at)
        except Exception:  # noqa: BLE001
            return "ok"
        now = datetime.now(timezone.utc)
        if now > due:
            return "breached"
        if (due - now).total_seconds() < 24 * 3600:
            return "due_soon"
        return "ok"

    def refresh_sla(self) -> list[dict]:
        """Recompute SLA state for all findings; returns those breached/due."""
        from sqlalchemy import select
        from ..core.db import Finding
        flagged = []
        with self.db.session() as s:
            for f in s.execute(select(Finding)).scalars().all():
                new = self._sla_state(f.due_at)
                if new != f.sla_state:
                    f.sla_state = new
                    flagged.append({"id": f.id, "sla_state": new})
            s.commit()
        return flagged

    def escalate(self, finding_id: int, actor: str = "system",
                 note: str = "") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.escalated = True
            if f.workflow_status in ("new", "reviewing"):
                f.workflow_status = "confirmed"
            f.updated_at = _now()
            self._event(s, finding_id, "escalated", note or "escalated", actor)
            s.commit()
            return self.get(finding_id)

    # ---- false positive / risk acceptance / approval / remediation ----
    def confirm_false_positive(self, finding_id: int, actor: str = "system",
                               note: str = "") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.fp_confirmed = True
            f.workflow_status = "closed"
            f.updated_at = _now()
            self._event(s, finding_id, "false_positive",
                        note or "confirmed false positive", actor)
            s.commit()
            return self.get(finding_id)

    def accept_risk(self, finding_id: int, actor: str = "system",
                    reason: str = "") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.risk_accepted = True
            f.approved_by = actor
            f.updated_at = _now()
            self._event(s, finding_id, "risk_accepted", reason, actor)
            s.commit()
            return self.get(finding_id)

    def approve(self, finding_id: int, actor: str = "system") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.approved_by = actor
            f.updated_at = _now()
            self._event(s, finding_id, "approved", f"approved by {actor}", actor)
            s.commit()
            return self.get(finding_id)

    def verify_remediation(self, finding_id: int, actor: str = "system") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            if f.workflow_status not in ("fixed", "verified"):
                raise WorkflowError(
                    f"cannot verify remediation from {f.workflow_status}")
            f.workflow_status = "verified"
            f.updated_at = _now()
            self._event(s, finding_id, "remediation_verified",
                        "remediation verified", actor)
            s.commit()
            return self.get(finding_id)

    # ---- evidence attachments (versioned) ----
    def attach_evidence(self, finding_id: int, filename: str, path: str,
                        sha256: str = "", actor: str = "system") -> dict:
        eid = self.db.add_evidence(finding_id, filename, path, sha256)
        with self.db.session() as s:
            self._event(s, finding_id, "evidence_added", filename, actor)
            s.commit()
        return {"id": eid, "filename": filename, "path": path, "sha256": sha256}

    def evidence(self, finding_id: int) -> list[dict]:
        return self.db.list_evidence(finding_id)

    # ---- finding templates ----
    TEMPLATES: dict[str, dict] = {
        "takeover": {"severity": "high", "remediation":
                     "Claim/remove the dangling resource or restore the CNAME."},
        "dangling_cname": {"severity": "medium", "remediation":
                           "Remove the stale CNAME record."},
    }

    def apply_template(self, finding_id: int, template: str,
                       actor: str = "system") -> dict:
        tpl = self.TEMPLATES.get(template)
        if not tpl:
            raise WorkflowError(f"unknown template: {template}")
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.severity = tpl["severity"]
            f.remediation = tpl["remediation"]
            f.updated_at = _now()
            self._event(s, finding_id, "template_applied", template, actor)
            s.commit()
            return self.get(finding_id)

    def find_duplicates(self) -> list[list[int]]:
        """Return groups of finding IDs that share (subdomain, target)."""
        with self.db.session() as s:
            rows = s.execute(select(Finding)).scalars().all()
        seen: dict[tuple, list[int]] = {}
        for f in rows:
            seen.setdefault((f.subdomain, f.target), []).append(f.id)
        return [ids for ids in seen.values() if len(ids) > 1]

    def compare(self, finding_id_a: int, finding_id_b: int) -> dict:
        """Compare two findings field-by-field, returning the differences."""
        a = self.get(finding_id_a)
        b = self.get(finding_id_b)
        keys = ("subdomain", "service", "target", "status", "severity",
                "workflow_status", "assignee", "team")
        diffs = {k: {"a": a.get(k), "b": b.get(k)}
                 for k in keys if a.get(k) != b.get(k)}
        return {"a": finding_id_a, "b": finding_id_b, "differences": diffs}

    def board(self, status: str | None = None) -> dict:
        """Return findings grouped by workflow status (kanban board)."""
        with self.db.session() as s:
            stmt = select(Finding)
            if status:
                stmt = stmt.where(Finding.workflow_status == status)
            rows = s.execute(stmt.order_by(Finding.id.desc())).scalars().all()
        board: dict[str, list] = {st: [] for st in VALID_STATES}
        for f in rows:
            board.setdefault(f.workflow_status, []).append(
                {"id": f.id, "subdomain": f.subdomain, "severity": f.severity,
                 "assignee": f.assignee})
        return board

    # ---- scoring / dedupe / promotion (spec 13) ----
    def set_cvss(self, finding_id: int, vector: str,
                 actor: str = "system") -> dict:
        """Set a CVSS vector, derive severity, and record an audit event."""
        from .cvss import score_vector
        scored = score_vector(vector)
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.cvss = json.dumps(scored, default=str)[:4000]
            f.severity = scored["severity"]
            f.updated_at = _now()
            self._event(s, finding_id, "cvss",
                        f"{scored['version']} {scored['score']} "
                        f"({scored['severity']})", actor)
            s.commit()
            return self.get(finding_id)

    def set_cwe(self, finding_id: int, cwe: str,
                actor: str = "system") -> dict:
        """Set the CWE and derive a default severity when no CVSS is present."""
        from .cvss import cwe_severity
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.cwe = cwe
            if not f.cvss or f.cvss == "{}":
                f.severity = cwe_severity(cwe)
            f.updated_at = _now()
            self._event(s, finding_id, "cwe", cwe, actor)
            s.commit()
            return self.get(finding_id)

    def dedupe(self, finding_id: int, duplicate_of: int,
               actor: str = "system") -> dict:
        """Mark a finding as a duplicate of another finding."""
        if duplicate_of == finding_id:
            raise WorkflowError("a finding cannot be a duplicate of itself")
        with self.db.session() as s:
            self._get(s, finding_id)
            self._get(s, duplicate_of)
        self.db.set_finding_duplicate(finding_id, duplicate_of, actor=actor)
        return self.get(finding_id)

    def promote_candidate(self, candidate: dict, *, program_id: int,
                          evidence_id: str = "",
                          actor: str = "system") -> dict:
        """Create a New finding from a validated candidate and link evidence."""
        fid = self.db.create_finding_from_candidate(
            program_id, candidate, status="new", evidence_id=evidence_id,
            actor=actor)
        return self.get(fid)