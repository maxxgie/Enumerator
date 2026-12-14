"""Unified finding lifecycle (Phase 8).

Every module submits security observations through one lifecycle:
observation/candidate -> validated -> confirmed finding. Dedup is by
(vulnerability class, location) across *all* source modules, so two
modules reporting the same issue converge on one candidate instead of
duplicating findings. Modules never create confirmed findings
directly; promotion goes through ``create_finding_from_candidate``.
"""

from __future__ import annotations

from .events import (
    DEFAULT_BUS,
    EVIDENCE_COLLECTED,
    FINDING_CANDIDATE_CREATED,
    FINDING_CONFIDENCE_UPDATED,
    FINDING_CONFIRMED,
    FINDING_OBSERVATION_RECORDED,
    PlatformEventBus,
)

_ACTIVE_STATUSES = {"candidate", "validated", "confirmed",
                    "investigating", "validating"}
_CONFIDENCE_LEVELS = {"low", "medium", "high", "critical"}


class FindingLifecycle:
    def __init__(self, db, bus: PlatformEventBus | None = None) -> None:
        self.db = db
        self.bus = bus or DEFAULT_BUS

    def submit(self, program_id: int, source_module: str,
               vuln_class: str, location: str = "",
               confidence: str = "low", evidence_digest: str = "",
               asset_id: int | None = None) -> dict:
        """Record an observation as a deduped candidate.

        Returns ``{candidate_id, created, vuln_class, location,
        source_module}``; ``created`` is False when an active
        candidate for the same class+location already exists.
        """
        if confidence not in _CONFIDENCE_LEVELS:
            confidence = "low"
        for existing in self.db.list_vuln_candidates(
                program_id, vuln_class=vuln_class, limit=500):
            if existing.get("location") == location and (
                    existing.get("status") or "candidate") in _ACTIVE_STATUSES:
                self.bus.publish(
                    FINDING_OBSERVATION_RECORDED, program_id,
                    source_module=source_module,
                    data={"candidate_id": existing.get("id"),
                          "vuln_class": vuln_class, "location": location,
                          "deduped": True})
                return {"candidate_id": existing.get("id"),
                        "created": False, "vuln_class": vuln_class,
                        "location": location,
                        "source_module": source_module}
        candidate_id = self.db.record_vuln_candidate(
            program_id, vuln_class, location=location,
            rule=f"module:{source_module}", confidence=confidence,
            asset_id=asset_id)
        if evidence_digest:
            self.db.record_vuln_evidence(candidate_id, evidence_digest)
            self.bus.publish(
                EVIDENCE_COLLECTED, program_id,
                source_module=source_module,
                data={"candidate_id": candidate_id,
                      "digest": evidence_digest})
        self.bus.publish(
            FINDING_CANDIDATE_CREATED, program_id,
            source_module=source_module,
            data={"candidate_id": candidate_id,
                  "vuln_class": vuln_class, "location": location})
        return {"candidate_id": candidate_id, "created": True,
                "vuln_class": vuln_class, "location": location,
                "source_module": source_module}

    def transition(self, candidate_id: int, status: str,
                   program_id: int = 0, source_module: str = "",
                   confidence: str | None = None) -> None:
        """Move a candidate along the lifecycle and emit the change."""
        if not status or len(status) > 32:
            raise ValueError(f"invalid candidate status: {status!r}")
        self.db.update_candidate_status(candidate_id, status)
        self.bus.publish(
            FINDING_CONFIDENCE_UPDATED, program_id,
            source_module=source_module,
            data={"candidate_id": candidate_id, "status": status,
                  "confidence": confidence})

    def promote(self, program_id: int, candidate_id: int,
                source_module: str = "", evidence_id: str = "",
                status: str = "new") -> int:
        """Promote a validated candidate to a confirmed finding."""
        candidate = self.db.get_vuln_candidate(program_id, candidate_id)
        if candidate is None:
            raise ValueError(f"unknown candidate: {candidate_id}")
        finding_id = self.db.create_finding_from_candidate(
            program_id, candidate, status=status,
            evidence_id=evidence_id, actor=source_module or "system")
        self.bus.publish(
            FINDING_CONFIRMED, program_id,
            source_module=source_module,
            data={"candidate_id": candidate_id,
                  "finding_id": finding_id})
        return finding_id
