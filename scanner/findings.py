"""Finding management — full vulnerability lifecycle workflow.

States: new -> reviewing -> confirmed -> assigned -> fixed -> verified -> closed.
Provides assignment, comments (internal/external), remediation tracking, severity
changes, and an immutable event timeline. All actions are persisted via the ORM.
"""

from __future__ import annotations

from sqlalchemy import select

from .db import Finding, FindingComment, FindingEvent, _now

# Allowed forward/backward transitions for the lifecycle state machine.
TRANSITIONS: dict[str, set[str]] = {
    "new": {"reviewing", "closed"},
    "reviewing": {"confirmed", "new", "closed"},
    "confirmed": {"assigned", "reviewing", "closed"},
    "assigned": {"fixed", "confirmed", "closed"},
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

    def assign(self, finding_id: int, assignee: str, actor: str = "system") -> dict:
        with self.db.session() as s:
            f = self._get(s, finding_id)
            f.assignee = assignee
            if f.workflow_status in ("new", "reviewing", "confirmed"):
                f.workflow_status = "assigned"
            f.updated_at = _now()
            self._event(s, finding_id, "assigned", f"assigned to {assignee}", actor)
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
                    "workflow_status": f.workflow_status, "assignee": f.assignee,
                    "remediation": f.remediation, "created_at": f.created_at,
                    "updated_at": f.updated_at}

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