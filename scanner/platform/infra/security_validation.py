"""Security Validation and Confidence Intelligence Layer.

Evaluates external engine results before they become confirmed findings.
Reduces false positives, duplicate findings, low-confidence alerts, and
incomplete evidence to produce high-quality security intelligence.

Provides:
- Finding candidate system
- Validation workflow
- Evidence aggregation
- Confidence scoring
- Duplicate correlation
- False positive management
- Finding state lifecycle
- Verification history
- Analyst review support

Engine-agnostic: no engine-specific logic.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.security_validation")

# ---------------------------------------------------------------------------
# Finding candidate model
# ---------------------------------------------------------------------------

class CandidateStatus(str, Enum):
    DETECTED = "detected"
    CANDIDATE = "candidate"
    UNDER_VALIDATION = "under_validation"
    VALIDATED = "validated"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    FALSE_POSITIVE = "false_positive"
    REPORTED = "reported"
    RESOLVED = "resolved"
    REOPENED = "reopened"


class CandidateSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ValidationState(str, Enum):
    UNVALIDATED = "unvalidated"
    VALIDATING = "validating"
    VALIDATED = "validated"
    FAILED_VALIDATION = "failed_validation"
    SKIPPED = "skipped"


class ReviewDecision(str, Enum):
    ACCEPT = "accept"
    REJECT = "reject"
    MODIFY = "modify"
    DEFER = "defer"


@dataclass
class EvidenceItem:
    """A piece of evidence supporting a finding candidate."""

    evidence_id: str = field(default_factory=lambda: f"ev-{uuid.uuid4().hex[:12]}")
    source_engine: str = ""
    detection_type: str = ""
    data: str = ""
    request: str = ""
    response: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    fingerprint: str = ""
    confidence: float = 0.5
    collected_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "source_engine": self.source_engine,
            "detection_type": self.detection_type,
            "data": self.data,
            "request": self.request,
            "response": self.response,
            "headers": dict(self.headers),
            "fingerprint": self.fingerprint,
            "confidence": self.confidence,
            "collected_at": self.collected_at,
            "metadata": dict(self.metadata),
        }

    def similarity_hash(self) -> str:
        content = f"{self.source_engine}:{self.detection_type}:{self.data}:{self.fingerprint}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]


@dataclass
class FindingCandidate:
    """A candidate finding before validation."""

    candidate_id: str = field(default_factory=lambda: f"cand-{uuid.uuid4().hex[:12]}")
    title: str = ""
    description: str = ""
    category: str = "other"
    vulnerability_type: str = ""
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)

    # Target info
    affected_asset: str = ""
    affected_service: str = ""
    affected_endpoint: str = ""
    affected_technology: str = ""
    affected_port: Optional[int] = None

    # Risk info
    severity: CandidateSeverity = CandidateSeverity.MEDIUM
    initial_confidence: float = 0.5
    current_confidence: float = 0.5
    confidence_level: str = "possible"

    # Status
    status: CandidateStatus = CandidateStatus.DETECTED
    validation_state: ValidationState = ValidationState.UNVALIDATED

    # Evidence
    evidence: List[EvidenceItem] = field(default_factory=list)
    source_engines: List[str] = field(default_factory=list)
    detection_count: int = 1

    # Context
    asset_context: Dict[str, Any] = field(default_factory=dict)
    exposure: str = "internet"
    asset_importance: str = "medium"

    # Lifecycle
    first_discovered: float = field(default_factory=time.monotonic)
    last_observed: float = field(default_factory=time.monotonic)
    promoted_finding_id: Optional[str] = None
    rejection_reason: str = ""

    # History
    history: List[Dict[str, Any]] = field(default_factory=list)

    # Analyst review
    analyst_notes: List[str] = field(default_factory=list)
    reviewed_by: str = ""
    reviewed_at: Optional[float] = None
    review_decision: Optional[ReviewDecision] = None

    # Metadata
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "vulnerability_type": self.vulnerability_type,
            "cve_ids": list(self.cve_ids),
            "cwe_ids": list(self.cwe_ids),
            "affected_asset": self.affected_asset,
            "affected_service": self.affected_service,
            "affected_endpoint": self.affected_endpoint,
            "affected_technology": self.affected_technology,
            "affected_port": self.affected_port,
            "severity": self.severity.value,
            "initial_confidence": self.initial_confidence,
            "current_confidence": self.current_confidence,
            "confidence_level": self.confidence_level,
            "status": self.status.value,
            "validation_state": self.validation_state.value,
            "evidence": [e.to_dict() for e in self.evidence],
            "source_engines": list(self.source_engines),
            "detection_count": self.detection_count,
            "asset_context": dict(self.asset_context),
            "exposure": self.exposure,
            "asset_importance": self.asset_importance,
            "first_discovered": self.first_discovered,
            "last_observed": self.last_observed,
            "promoted_finding_id": self.promoted_finding_id,
            "rejection_reason": self.rejection_reason,
            "history": list(self.history),
            "analyst_notes": list(self.analyst_notes),
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at,
            "review_decision": self.review_decision.value if self.review_decision else None,
            "metadata": dict(self.metadata),
        }

    def add_history(self, action: str, details: Optional[Dict[str, Any]] = None,
                    actor: str = "system") -> None:
        self.history.append({
            "timestamp": time.monotonic(),
            "action": action,
            "details": details or {},
            "actor": actor,
        })

    def dedup_key(self) -> str:
        content = f"{self.category}:{self.vulnerability_type}:{self.affected_asset}:{self.affected_endpoint}:{self.affected_technology}"
        return hashlib.sha256(content.encode()).hexdigest()[:24]

    def add_evidence(self, evidence: EvidenceItem) -> None:
        self.evidence.append(evidence)
        if evidence.source_engine and evidence.source_engine not in self.source_engines:
            self.source_engines.append(evidence.source_engine)
        self.detection_count = len(self.source_engines) if self.source_engines else self.detection_count
        self.last_observed = time.monotonic()

    def update_confidence(self, new_confidence: float, reason: str = "") -> None:
        old = self.current_confidence
        self.current_confidence = min(1.0, max(0.0, new_confidence))
        self.add_history("confidence_update", {
            "old": old, "new": self.current_confidence, "reason": reason,
        })
        self._update_confidence_level()

    def _update_confidence_level(self) -> None:
        c = self.current_confidence
        if c >= 0.9:
            self.confidence_level = "confirmed"
        elif c >= 0.6:
            self.confidence_level = "probable"
        elif c >= 0.3:
            self.confidence_level = "possible"
        else:
            self.confidence_level = "weak"

    def transition_status(self, new_status: CandidateStatus, actor: str = "system",
                          reason: str = "") -> bool:
        valid_transitions = {
            CandidateStatus.DETECTED: {CandidateStatus.CANDIDATE, CandidateStatus.REJECTED},
            CandidateStatus.CANDIDATE: {CandidateStatus.UNDER_VALIDATION, CandidateStatus.REJECTED, CandidateStatus.FALSE_POSITIVE},
            CandidateStatus.UNDER_VALIDATION: {CandidateStatus.VALIDATED, CandidateStatus.REJECTED, CandidateStatus.FALSE_POSITIVE},
            CandidateStatus.VALIDATED: {CandidateStatus.CONFIRMED, CandidateStatus.REJECTED, CandidateStatus.FALSE_POSITIVE},
            CandidateStatus.CONFIRMED: {CandidateStatus.REPORTED, CandidateStatus.RESOLVED, CandidateStatus.REOPENED},
            CandidateStatus.REPORTED: {CandidateStatus.RESOLVED, CandidateStatus.REOPENED},
            CandidateStatus.RESOLVED: {CandidateStatus.REOPENED},
            CandidateStatus.REJECTED: {CandidateStatus.DETECTED},
            CandidateStatus.FALSE_POSITIVE: {CandidateStatus.DETECTED},
            CandidateStatus.REOPENED: {CandidateStatus.CANDIDATE},
        }
        if new_status not in valid_transitions.get(self.status, set()):
            return False
        old = self.status
        self.status = new_status
        self.add_history("status_change", {"from": old.value, "to": new_status.value, "reason": reason}, actor=actor)
        return True


# ---------------------------------------------------------------------------
# Confidence scoring engine
# ---------------------------------------------------------------------------

class ConfidenceScorer:
    """Calculates confidence scores for finding candidates."""

    def __init__(self):
        self._weights = {
            "source_count": 0.25,
            "evidence_quality": 0.25,
            "validation_result": 0.30,
            "asset_context": 0.10,
            "historical_accuracy": 0.10,
        }

    def score(self, candidate: FindingCandidate,
              validation_results: Optional[List[Dict[str, Any]]] = None) -> float:
        """Calculate confidence score for a candidate."""
        validation_results = validation_results or []
        score = candidate.initial_confidence

        # Source count bonus
        source_count = len(candidate.source_engines)
        if source_count > 1:
            score += min(0.15, (source_count - 1) * 0.05)

        # Evidence quality
        evidence_quality = self._evidence_quality(candidate)
        score += evidence_quality * self._weights["evidence_quality"]

        # Validation results
        if validation_results:
            val_score = self._validation_score(validation_results)
            score += val_score * self._weights["validation_result"]

        # Asset context
        context_score = self._asset_context_score(candidate)
        score += context_score * self._weights["asset_context"]

        # Historical accuracy (placeholder - would use real data)
        score += 0.05 * self._weights["historical_accuracy"]

        # Deduplication penalty
        if candidate.detection_count > 1:
            score += min(0.1, (candidate.detection_count - 1) * 0.02)

        score = min(1.0, max(0.0, score))
        return round(score, 3)

    def _evidence_quality(self, candidate: FindingCandidate) -> float:
        if not candidate.evidence:
            return 0.0
        quality = 0.0
        has_request = any(e.request for e in candidate.evidence)
        has_response = any(e.response for e in candidate.evidence)
        has_fingerprint = any(e.fingerprint for e in candidate.evidence)
        evidence_count = len(candidate.evidence)

        if evidence_count >= 3:
            quality += 0.4
        elif evidence_count >= 1:
            quality += 0.2 * evidence_count

        if has_request and has_response:
            quality += 0.3
        if has_fingerprint:
            quality += 0.2

        return min(1.0, quality)

    def _validation_score(self, results: List[Dict[str, Any]]) -> float:
        if not results:
            return 0.0
        passed = sum(1 for r in results if r.get("result") == "passed")
        partial = sum(1 for r in results if r.get("result") == "partial")
        total = len(results)
        return (passed + partial * 0.5) / total

    def _asset_context_score(self, candidate: FindingCandidate) -> float:
        score = 0.5
        if candidate.exposure == "internet":
            score += 0.2
        if candidate.asset_importance in ("critical", "high"):
            score += 0.2
        if candidate.asset_context.get("in_scope", True):
            score += 0.1
        return min(1.0, score)

    def merge_confidences(self, confidences: List[float]) -> float:
        """Merge multiple confidence scores."""
        if not confidences:
            return 0.0
        if len(confidences) == 1:
            return confidences[0]
        avg = sum(confidences) / len(confidences)
        if all(c >= 0.7 for c in confidences):
            avg = min(1.0, avg + 0.05 * len(confidences))
        return round(avg, 3)

    def confidence_level(self, confidence: float) -> str:
        if confidence >= 0.9:
            return "confirmed"
        elif confidence >= 0.6:
            return "probable"
        elif confidence >= 0.3:
            return "possible"
        return "weak"


# ---------------------------------------------------------------------------
# Duplicate correlation engine
# ---------------------------------------------------------------------------

class DuplicateCorrelator:
    """Correlates and deduplicates finding candidates across engines."""

    def __init__(self):
        self._seen: Dict[str, FindingCandidate] = {}  # dedup_key -> candidate
        self._lock = threading.RLock()

    def find_duplicate(self, candidate: FindingCandidate) -> Optional[FindingCandidate]:
        key = candidate.dedup_key()
        with self._lock:
            return self._seen.get(key)

    def find_similar(self, candidate: FindingCandidate,
                     threshold: float = 0.7) -> List[FindingCandidate]:
        """Find similar candidates (same asset + category)."""
        similar = []
        with self._lock:
            for existing in self._seen.values():
                if existing.candidate_id == candidate.candidate_id:
                    continue
                if (existing.affected_asset == candidate.affected_asset and
                        existing.category == candidate.category):
                    similar.append(existing)
                elif (existing.affected_asset == candidate.affected_asset and
                      existing.vulnerability_type == candidate.vulnerability_type):
                    similar.append(existing)
        return similar

    def register(self, candidate: FindingCandidate) -> Optional[FindingCandidate]:
        """Register a candidate. Returns existing if duplicate."""
        key = candidate.dedup_key()
        with self._lock:
            existing = self._seen.get(key)
            if existing is not None:
                # merge evidence
                for ev in candidate.evidence:
                    if ev.evidence_id not in {e.evidence_id for e in existing.evidence}:
                        existing.evidence.append(ev)
                # merge source engines
                for engine in candidate.source_engines:
                    if engine not in existing.source_engines:
                        existing.source_engines.append(engine)
                existing.last_observed = time.monotonic()
                return existing
            self._seen[key] = candidate
            return None

    def merge_candidates(self, target: FindingCandidate,
                         source: FindingCandidate) -> None:
        """Merge source into target."""
        for ev in source.evidence:
            if ev.evidence_id not in {e.evidence_id for e in target.evidence}:
                target.evidence.append(ev)
        for engine in source.source_engines:
            if engine not in target.source_engines:
                target.source_engines.append(engine)
        target.detection_count += source.detection_count
        if source.last_observed > target.last_observed:
            target.last_observed = source.last_observed
        for note in source.analyst_notes:
            if note not in target.analyst_notes:
                target.analyst_notes.append(note)
        target.add_history("merged", {"source": source.candidate_id})

    def get_all(self) -> List[FindingCandidate]:
        with self._lock:
            return list(self._seen.values())

    def count(self) -> int:
        with self._lock:
            return len(self._seen)

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


# ---------------------------------------------------------------------------
# False positive manager
# ---------------------------------------------------------------------------

@dataclass
class FalsePositiveRecord:
    """Record of a marked false positive."""

    record_id: str = field(default_factory=lambda: f"fp-{uuid.uuid4().hex[:12]}")
    candidate_id: str = ""
    reason: str = ""
    marked_by: str = ""
    marked_at: float = field(default_factory=time.monotonic)
    pattern: str = ""  # pattern to prevent recurrence
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "candidate_id": self.candidate_id,
            "reason": self.reason,
            "marked_by": self.marked_by,
            "marked_at": self.marked_at,
            "pattern": self.pattern,
            "metadata": dict(self.metadata),
        }


class FalsePositiveManager:
    """Manages false positive tracking and prevention."""

    def __init__(self):
        self._records: List[FalsePositiveRecord] = []
        self._patterns: Set[str] = set()
        self._lock = threading.RLock()

    def detect_false_positive(self, candidate: FindingCandidate,
                             context: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        """Quick check if a detection is likely a false positive."""
        ctx = context or candidate.asset_context or {}
        reasons = []

        # Weak evidence check
        evidence_count = len(candidate.evidence)
        if evidence_count == 0:
            reasons.append("no evidence provided")

        # Single weak source
        source_count = len(candidate.source_engines)
        if source_count == 1 and not any(e.confidence >= 0.7 for e in candidate.evidence):
            reasons.append("single unreliable source")

        # Scope mismatch
        if not ctx.get("in_scope", True):
            reasons.append("target not in scope")

        # Low confidence with no validation
        if candidate.current_confidence < 0.3 and candidate.status == CandidateStatus.DETECTED:
            reasons.append("very low confidence detection")

        is_fp = len(reasons) >= 2
        reason_str = "; ".join(reasons) if reasons else "no false positive indicators"
        return is_fp, reason_str

    def mark_false_positive(self, candidate: FindingCandidate,
                            reason: str, marked_by: str = "system",
                            pattern: str = "") -> FalsePositiveRecord:
        record = FalsePositiveRecord(
            candidate_id=candidate.candidate_id,
            reason=reason,
            marked_by=marked_by,
            pattern=pattern or candidate.dedup_key(),
        )
        with self._lock:
            self._records.append(record)
            self._patterns.add(record.pattern)
        candidate.status = CandidateStatus.FALSE_POSITIVE
        candidate.rejection_reason = reason
        candidate.add_history("false_positive", {"reason": reason}, actor=marked_by)
        logger.info("false positive marked: %s (%s)", candidate.candidate_id, reason)
        return record

    def is_known_false_positive(self, candidate: FindingCandidate) -> bool:
        with self._lock:
            return candidate.dedup_key() in self._patterns

    def get_records(self, limit: int = 100) -> List[FalsePositiveRecord]:
        with self._lock:
            return list(self._records[-limit:])

    def get_patterns(self) -> List[str]:
        with self._lock:
            return list(self._patterns)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "total_false_positives": len(self._records),
                "patterns_tracked": len(self._patterns),
            }


# ---------------------------------------------------------------------------
# Analyst review support
# ---------------------------------------------------------------------------

@dataclass
class ReviewRecord:
    """Record of an analyst review action."""

    review_id: str = field(default_factory=lambda: f"rev-{uuid.uuid4().hex[:12]}")
    candidate_id: str = ""
    reviewer: str = ""
    decision: ReviewDecision = ReviewDecision.DEFER
    notes: str = ""
    severity_override: Optional[str] = None
    confidence_override: Optional[float] = None
    evidence_added: List[str] = field(default_factory=list)
    reviewed_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "review_id": self.review_id,
            "candidate_id": self.candidate_id,
            "reviewer": self.reviewer,
            "decision": self.decision.value,
            "notes": self.notes,
            "severity_override": self.severity_override,
            "confidence_override": self.confidence_override,
            "evidence_added": list(self.evidence_added),
            "reviewed_at": self.reviewed_at,
            "metadata": dict(self.metadata),
        }


class AnalystReviewManager:
    """Manages analyst review of finding candidates."""

    def __init__(self):
        self._reviews: List[ReviewRecord] = []
        self._lock = threading.RLock()

    def review(self, candidate: FindingCandidate, reviewer: str,
               decision: ReviewDecision, notes: str = "",
               severity_override: Optional[str] = None,
               confidence_override: Optional[float] = None,
               evidence_ids: Optional[List[str]] = None) -> ReviewRecord:
        record = ReviewRecord(
            candidate_id=candidate.candidate_id,
            reviewer=reviewer,
            decision=decision,
            notes=notes,
            severity_override=severity_override,
            confidence_override=confidence_override,
            evidence_added=evidence_ids or [],
        )
        with self._lock:
            self._reviews.append(record)

        candidate.reviewed_by = reviewer
        candidate.reviewed_at = record.reviewed_at
        candidate.review_decision = decision
        if notes:
            candidate.analyst_notes.append(f"[{reviewer}] {notes}")

        if decision == ReviewDecision.ACCEPT:
            candidate.status = CandidateStatus.CONFIRMED
            if severity_override:
                try:
                    candidate.severity = CandidateSeverity(severity_override)
                except ValueError:
                    pass
            if confidence_override is not None:
                candidate.update_confidence(confidence_override, "analyst override")
            candidate.add_history("analyst_accepted", {"reviewer": reviewer}, actor=reviewer)
        elif decision == ReviewDecision.REJECT:
            candidate.status = CandidateStatus.REJECTED
            candidate.rejection_reason = notes or "rejected by analyst"
            candidate.add_history("analyst_rejected", {"reviewer": reviewer, "reason": notes}, actor=reviewer)
        elif decision == ReviewDecision.MODIFY:
            if severity_override:
                try:
                    candidate.severity = CandidateSeverity(severity_override)
                except ValueError:
                    pass
            if confidence_override is not None:
                candidate.update_confidence(confidence_override, "analyst modification")
            candidate.add_history("analyst_modified", {"reviewer": reviewer}, actor=reviewer)
        elif decision == ReviewDecision.DEFER:
            candidate.add_history("analyst_deferred", {"reviewer": reviewer}, actor=reviewer)

        logger.info("analyst review: %s %s by %s", candidate.candidate_id, decision.value, reviewer)
        return record

    def get_reviews(self, candidate_id: str = "", reviewer: str = "",
                    limit: int = 100) -> List[ReviewRecord]:
        with self._lock:
            reviews = list(self._reviews)
        if candidate_id:
            reviews = [r for r in reviews if r.candidate_id == candidate_id]
        if reviewer:
            reviews = [r for r in reviews if r.reviewer == reviewer]
        return reviews[-limit:]

    def get_pending_reviews(self, candidates: List[FindingCandidate]) -> List[FindingCandidate]:
        """Get candidates pending analyst review."""
        pending = []
        for c in candidates:
            if c.status in (CandidateStatus.VALIDATED, CandidateStatus.CANDIDATE) and c.review_decision is None:
                pending.append(c)
        return pending

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            decisions = defaultdict(int)
            for r in self._reviews:
                decisions[r.decision.value] += 1
            return {
                "total_reviews": len(self._reviews),
                "decisions": dict(decisions),
                "unique_reviewers": len(set(r.reviewer for r in self._reviews)),
            }


# ---------------------------------------------------------------------------
# Validation history tracker
# ---------------------------------------------------------------------------

@dataclass
class ValidationHistoryEntry:
    """A validation history entry."""

    entry_id: str = field(default_factory=lambda: f"vh-{uuid.uuid4().hex[:12]}")
    candidate_id: str = ""
    action: str = ""
    actor: str = "system"
    timestamp: float = field(default_factory=time.monotonic)
    details: Dict[str, Any] = field(default_factory=dict)
    confidence_before: float = 0.0
    confidence_after: float = 0.0

    def to_dict(self) -> dict:
        return {
            "entry_id": self.entry_id,
            "candidate_id": self.candidate_id,
            "action": self.action,
            "actor": self.actor,
            "timestamp": self.timestamp,
            "details": dict(self.details),
            "confidence_before": self.confidence_before,
            "confidence_after": self.confidence_after,
        }


class ValidationHistoryTracker:
    """Tracks validation history for candidates."""

    def __init__(self, max_entries: int = 50000):
        self.max_entries = max_entries
        self._entries: List[ValidationHistoryEntry] = []
        self._lock = threading.RLock()

    def record(self, candidate_id: str, action: str, actor: str = "system",
               details: Optional[Dict[str, Any]] = None,
               confidence_before: float = 0.0,
               confidence_after: float = 0.0) -> ValidationHistoryEntry:
        entry = ValidationHistoryEntry(
            candidate_id=candidate_id,
            action=action,
            actor=actor,
            details=details or {},
            confidence_before=confidence_before,
            confidence_after=confidence_after,
        )
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                self._entries = self._entries[-self.max_entries:]
        return entry

    def get_history(self, candidate_id: str = "", action: str = "",
                    actor: str = "", limit: int = 100) -> List[ValidationHistoryEntry]:
        with self._lock:
            entries = list(self._entries)
        if candidate_id:
            entries = [e for e in entries if e.candidate_id == candidate_id]
        if action:
            entries = [e for e in entries if e.action == action]
        if actor:
            entries = [e for e in entries if e.actor == actor]
        return entries[-limit:]

    def get_timeline(self, candidate_id: str) -> List[Dict[str, Any]]:
        entries = self.get_history(candidate_id=candidate_id)
        return [e.to_dict() for e in entries]

    def count(self) -> int:
        with self._lock:
            return len(self._entries)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            actions = defaultdict(int)
            for e in self._entries:
                actions[e.action] += 1
            return {
                "total_entries": len(self._entries),
                "actions": dict(actions),
                "unique_candidates": len(set(e.candidate_id for e in self._entries)),
            }


# ---------------------------------------------------------------------------
# Security validation manager (orchestrator)
# ---------------------------------------------------------------------------

class SecurityValidationManager:
    """Orchestrates the full security validation and confidence intelligence pipeline.

    Flow:
    Engine Results → Candidate Findings → Correlation → Validation →
    Confidence Scoring → Analyst Review → Confirmed Findings
    """

    def __init__(self):
        self.correlator = DuplicateCorrelator()
        self.confidence_scorer = ConfidenceScorer()
        self.false_positive_manager = FalsePositiveManager()
        self.analyst_review_manager = AnalystReviewManager()
        self.history_tracker = ValidationHistoryTracker()
        self._candidates: Dict[str, FindingCandidate] = {}
        self._lock = threading.RLock()

    def submit_candidate(self, candidate: FindingCandidate) -> str:
        """Submit a new finding candidate."""
        with self._lock:
            # check for duplicate
            existing = self.correlator.register(candidate)
            if existing is not None:
                # merge into existing
                self.correlator.merge_candidates(existing, candidate)
                existing.add_history("duplicate_submitted", {"original": candidate.candidate_id})
                self.history_tracker.record(
                    existing.candidate_id, "duplicate_merged",
                    details={"source_candidate": candidate.candidate_id},
                )
                return existing.candidate_id
            self._candidates[candidate.candidate_id] = candidate
        candidate.add_history("submitted", {})
        self.history_tracker.record(candidate.candidate_id, "submitted")
        logger.info("candidate submitted: %s (%s)", candidate.candidate_id, candidate.title)
        return candidate.candidate_id

    def add_evidence(self, candidate_id: str, evidence: EvidenceItem) -> bool:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return False
        candidate.add_evidence(evidence)
        candidate.add_history("evidence_added", {"evidence_id": evidence.evidence_id})
        self.history_tracker.record(
            candidate_id, "evidence_added",
            details={"evidence_id": evidence.evidence_id, "source": evidence.source_engine},
        )
        return True

    def validate_candidate(self, candidate_id: str,
                           validation_results: Optional[List[Dict[str, Any]]] = None) -> float:
        """Validate a candidate and update confidence. Returns new confidence."""
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return 0.0

        candidate.status = CandidateStatus.UNDER_VALIDATION
        candidate.validation_state = ValidationState.VALIDATING
        candidate.add_history("validation_started", {})

        # check false positive
        is_fp, fp_reason = self.false_positive_manager.detect_false_positive(candidate, candidate.asset_context)
        if is_fp:
            candidate.status = CandidateStatus.FALSE_POSITIVE
            candidate.rejection_reason = fp_reason
            candidate.validation_state = ValidationState.FAILED_VALIDATION
            candidate.add_history("false_positive_detected", {"reason": fp_reason})
            self.history_tracker.record(
                candidate_id, "false_positive_detected", details={"reason": fp_reason},
            )
            return candidate.current_confidence

        # calculate confidence
        new_confidence = self.confidence_scorer.score(candidate, validation_results)
        candidate.update_confidence(new_confidence, "validation")

        # determine status based on confidence
        if new_confidence >= 0.9:
            candidate.status = CandidateStatus.VALIDATED
            candidate.validation_state = ValidationState.VALIDATED
        elif new_confidence >= 0.6:
            candidate.status = CandidateStatus.VALIDATED
            candidate.validation_state = ValidationState.VALIDATED
        else:
            candidate.status = CandidateStatus.CANDIDATE
            candidate.validation_state = ValidationState.UNVALIDATED

        candidate.add_history("validation_completed", {"confidence": new_confidence})
        self.history_tracker.record(
            candidate_id, "validation_completed",
            confidence_before=candidate.initial_confidence,
            confidence_after=new_confidence,
            details={"validation_results": validation_results or []},
        )
        return new_confidence

    def confirm_candidate(self, candidate_id: str, promoted_finding_id: str = "") -> bool:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return False
        candidate.status = CandidateStatus.CONFIRMED
        candidate.promoted_finding_id = promoted_finding_id or f"finding-{uuid.uuid4().hex[:12]}"
        candidate.add_history("confirmed", {"finding_id": candidate.promoted_finding_id})
        self.history_tracker.record(
            candidate_id, "confirmed",
            details={"finding_id": candidate.promoted_finding_id},
        )
        return True

    def reject_candidate(self, candidate_id: str, reason: str = "",
                         actor: str = "system") -> bool:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return False
        candidate.status = CandidateStatus.REJECTED
        candidate.rejection_reason = reason
        candidate.add_history("rejected", {"reason": reason}, actor=actor)
        self.history_tracker.record(
            candidate_id, "rejected", actor=actor, details={"reason": reason},
        )
        return True

    def mark_false_positive(self, candidate_id: str, reason: str,
                            marked_by: str = "system") -> Optional[FalsePositiveRecord]:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return None
        record = self.false_positive_manager.mark_false_positive(candidate, reason, marked_by)
        self.history_tracker.record(
            candidate_id, "false_positive_marked",
            actor=marked_by, details={"reason": reason},
        )
        return record

    def analyst_review(self, candidate_id: str, reviewer: str,
                       decision: ReviewDecision, notes: str = "",
                       severity_override: Optional[str] = None,
                       confidence_override: Optional[float] = None) -> Optional[ReviewRecord]:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return None
        record = self.analyst_review_manager.review(
            candidate, reviewer, decision, notes, severity_override, confidence_override,
        )
        self.history_tracker.record(
            candidate_id, f"analyst_{decision.value}",
            actor=reviewer, details={"notes": notes},
        )
        return record

    def get_candidate(self, candidate_id: str) -> Optional[FindingCandidate]:
        with self._lock:
            return self._candidates.get(candidate_id)

    def list_candidates(self, status: Optional[CandidateStatus] = None,
                        severity: Optional[CandidateSeverity] = None,
                        min_confidence: Optional[float] = None) -> List[FindingCandidate]:
        with self._lock:
            candidates = list(self._candidates.values())
        if status:
            candidates = [c for c in candidates if c.status == status]
        if severity:
            candidates = [c for c in candidates if c.severity == severity]
        if min_confidence is not None:
            candidates = [c for c in candidates if c.current_confidence >= min_confidence]
        return candidates

    def get_pending_validation(self) -> List[FindingCandidate]:
        with self._lock:
            return [c for c in self._candidates.values()
                    if c.status in (CandidateStatus.DETECTED, CandidateStatus.CANDIDATE)]

    def get_pending_review(self) -> List[FindingCandidate]:
        return self.analyst_review_manager.get_pending_reviews(list(self._candidates.values()))

    def get_validation_queue_view(self) -> List[Dict[str, Any]]:
        """Get validation queue view for GUI."""
        candidates = self.get_pending_validation()
        return [
            {
                "candidate_id": c.candidate_id,
                "title": c.title,
                "severity": c.severity.value,
                "confidence": c.current_confidence,
                "confidence_level": c.confidence_level,
                "status": c.status.value,
                "source_engines": list(c.source_engines),
                "evidence_count": len(c.evidence),
            }
            for c in sorted(candidates, key=lambda x: x.current_confidence)
        ]

    def get_finding_detail(self, candidate_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed finding view for GUI."""
        candidate = self.get_candidate(candidate_id)
        if candidate is None:
            return None
        history = self.history_tracker.get_timeline(candidate_id)
        reviews = self.analyst_review_manager.get_reviews(candidate_id=candidate_id)
        return {
            "candidate": candidate.to_dict(),
            "history": history,
            "reviews": [r.to_dict() for r in reviews],
            "is_known_false_positive": self.false_positive_manager.is_known_false_positive(candidate),
        }

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            candidates = list(self._candidates.values())
        status_counts = defaultdict(int)
        severity_counts = defaultdict(int)
        for c in candidates:
            status_counts[c.status.value] += 1
            severity_counts[c.severity.value] += 1
        confirmed = sum(1 for c in candidates if c.status == CandidateStatus.CONFIRMED)
        rejected = sum(1 for c in candidates if c.status == CandidateStatus.REJECTED)
        fp = sum(1 for c in candidates if c.status == CandidateStatus.FALSE_POSITIVE)
        return {
            "total_candidates": len(candidates),
            "status_distribution": dict(status_counts),
            "severity_distribution": dict(severity_counts),
            "confirmed": confirmed,
            "rejected": rejected,
            "false_positives": fp,
            "pending_validation": len(self.get_pending_validation()),
            "pending_review": len(self.get_pending_review()),
            "correlator_count": self.correlator.count(),
            "false_positive_stats": self.false_positive_manager.stats(),
            "analyst_review_stats": self.analyst_review_manager.stats(),
            "history_stats": self.history_tracker.stats(),
        }

    def get_report_summary(self) -> Dict[str, Any]:
        """Get reporting summary with confidence breakdown."""
        with self._lock:
            candidates = list(self._candidates.values())
        confirmed = [c for c in candidates if c.status == CandidateStatus.CONFIRMED]
        candidates_pending = [c for c in candidates if c.status in (
            CandidateStatus.DETECTED, CandidateStatus.CANDIDATE, CandidateStatus.UNDER_VALIDATION,
        )]
        rejected = [c for c in candidates if c.status == CandidateStatus.REJECTED]
        fp = [c for c in candidates if c.status == CandidateStatus.FALSE_POSITIVE]

        avg_confidence = (
            sum(c.current_confidence for c in confirmed) / len(confirmed)
            if confirmed else 0.0
        )

        return {
            "confirmed_findings": len(confirmed),
            "candidates_requiring_review": len(candidates_pending),
            "rejected": len(rejected),
            "false_positives": len(fp),
            "average_confidence": round(avg_confidence, 3),
            "high_confidence_count": sum(1 for c in confirmed if c.current_confidence >= 0.9),
            "medium_confidence_count": sum(1 for c in confirmed if 0.6 <= c.current_confidence < 0.9),
            "low_confidence_count": sum(1 for c in confirmed if c.current_confidence < 0.6),
        }

    def clear(self) -> None:
        with self._lock:
            self._candidates.clear()
            self.correlator.clear()
            self.false_positive_manager = FalsePositiveManager()


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_security_validation_manager() -> SecurityValidationManager:
    return SecurityValidationManager()


def create_confidence_scorer() -> ConfidenceScorer:
    return ConfidenceScorer()


def create_duplicate_correlator() -> DuplicateCorrelator:
    return DuplicateCorrelator()


def create_false_positive_manager() -> FalsePositiveManager:
    return FalsePositiveManager()


def create_analyst_review_manager() -> AnalystReviewManager:
    return AnalystReviewManager()


def create_validation_history_tracker() -> ValidationHistoryTracker:
    return ValidationHistoryTracker()


__all__ = [
    "CandidateStatus", "CandidateSeverity", "ValidationState", "ReviewDecision",
    "EvidenceItem", "FindingCandidate",
    "ConfidenceScorer", "DuplicateCorrelator", "FalsePositiveManager",
    "FalsePositiveRecord", "AnalystReviewManager", "ReviewRecord",
    "ValidationHistoryTracker", "ValidationHistoryEntry",
    "SecurityValidationManager",
    "create_security_validation_manager", "create_confidence_scorer",
    "create_duplicate_correlator", "create_false_positive_manager",
    "create_analyst_review_manager", "create_validation_history_tracker",
]
