"""Findings Intelligence, Vulnerability Lifecycle, and Risk Management Layer.

Converts raw detections, intelligence correlations, and engine outputs into
structured, validated, prioritized security findings.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.findings_intelligence")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class FindingStatus(str, Enum):
    NEW = "new"
    CONFIRMED = "confirmed"
    ASSIGNED = "assigned"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    VERIFIED = "verified"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    SUPPRESSED = "suppressed"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_ORDER = {
    FindingSeverity.CRITICAL: 0,
    FindingSeverity.HIGH: 1,
    FindingSeverity.MEDIUM: 2,
    FindingSeverity.LOW: 3,
    FindingSeverity.INFO: 4,
}


class FindingCategory(str, Enum):
    VULNERABILITY = "vulnerability"
    MISCONFIGURATION = "misconfiguration"
    EXPOSURE = "exposure"
    INFORMATION_DISCLOSURE = "information_disclosure"
    WEAK_CRYPTO = "weak_crypto"
    DEFAULT_CREDENTIALS = "default_credentials"
    INJECTION = "injection"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    OUTDATED_COMPONENT = "outdated_component"
    SECURITY_HEADER = "security_header"
    NETWORK = "network"
    OTHER = "other"


class ValidationState(str, Enum):
    UNVALIDATED = "unvalidated"
    VALIDATING = "validating"
    VALIDATED = "validated"
    FAILED_VALIDATION = "failed_validation"
    SKIPPED = "skipped"


class ConfidenceLevel(str, Enum):
    CONFIRMED = "confirmed"       # 90-100%
    PROBABLE = "probable"         # 60-89%
    POSSIBLE = "possible"         # 30-59%
    WEAK = "weak"                 # 0-29%


class AssetImportance(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ExposureLevel(str, Enum):
    INTERNET = "internet"
    INTERNAL = "internal"
    RESTRICTED = "restricted"


class CandidateState(str, Enum):
    PENDING = "pending"
    PROCESSING = "processing"
    PROMOTED = "promoted"
    REJECTED = "rejected"
    DUPLICATE = "duplicate"


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass
class Evidence:
    """Evidence supporting a finding."""

    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source_engine: str = ""
    detection_type: str = ""
    data: str = ""
    request: str = ""
    response: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    fingerprint: str = ""
    confidence: float = 1.0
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
        """Generate a hash for deduplication comparison."""
        content = f"{self.source_engine}:{self.detection_type}:{self.data}:{self.fingerprint}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Finding (core data model)
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A structured security finding."""

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    category: FindingCategory = FindingCategory.OTHER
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
    severity: FindingSeverity = FindingSeverity.MEDIUM
    risk_score: float = 0.0
    confidence: float = 0.5
    confidence_level: ConfidenceLevel = ConfidenceLevel.POSSIBLE
    impact: str = ""
    exploit_available: bool = False

    # Exposure & importance
    exposure: ExposureLevel = ExposureLevel.INTERNET
    asset_importance: AssetImportance = AssetImportance.MEDIUM

    # Evidence
    evidence: List[Evidence] = field(default_factory=list)

    # Lifecycle
    status: FindingStatus = FindingStatus.NEW
    validation_state: ValidationState = ValidationState.UNVALIDATED
    assigned_to: str = ""
    tags: List[str] = field(default_factory=list)

    # Metadata
    first_discovered: float = field(default_factory=time.monotonic)
    last_observed: float = field(default_factory=time.monotonic)
    resolved_at: Optional[float] = None
    verified_at: Optional[float] = None
    closed_at: Optional[float] = None

    # Remediation
    remediation: str = ""
    remediation_status: str = "not_started"  # not_started, in_progress, completed
    remediation_notes: str = ""

    # False positive / accepted risk
    false_positive_reason: str = ""
    accepted_risk_reason: str = ""
    suppressed_until: Optional[float] = None

    # History
    history: List[Dict[str, Any]] = field(default_factory=list)

    # Relationships
    related_findings: List[str] = field(default_factory=list)
    parent_finding: str = ""

    # Source tracking
    source_engines: List[str] = field(default_factory=list)
    detection_count: int = 1

    # References
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "vulnerability_type": self.vulnerability_type,
            "cve_ids": list(self.cve_ids),
            "cwe_ids": list(self.cwe_ids),
            "affected_asset": self.affected_asset,
            "affected_service": self.affected_service,
            "affected_endpoint": self.affected_endpoint,
            "affected_technology": self.affected_technology,
            "affected_port": self.affected_port,
            "severity": self.severity.value,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "confidence_level": self.confidence_level.value,
            "impact": self.impact,
            "exploit_available": self.exploit_available,
            "exposure": self.exposure.value,
            "asset_importance": self.asset_importance.value,
            "evidence": [e.to_dict() for e in self.evidence],
            "status": self.status.value,
            "validation_state": self.validation_state.value,
            "assigned_to": self.assigned_to,
            "tags": list(self.tags),
            "first_discovered": self.first_discovered,
            "last_observed": self.last_observed,
            "resolved_at": self.resolved_at,
            "verified_at": self.verified_at,
            "closed_at": self.closed_at,
            "remediation": self.remediation,
            "remediation_status": self.remediation_status,
            "remediation_notes": self.remediation_notes,
            "false_positive_reason": self.false_positive_reason,
            "accepted_risk_reason": self.accepted_risk_reason,
            "suppressed_until": self.suppressed_until,
            "history": list(self.history),
            "related_findings": list(self.related_findings),
            "parent_finding": self.parent_finding,
            "source_engines": list(self.source_engines),
            "detection_count": self.detection_count,
            "references": list(self.references),
        }

    def dedup_key(self) -> str:
        """Generate a key for deduplication."""
        content = f"{self.category.value}:{self.vulnerability_type}:{self.affected_asset}:{self.affected_endpoint}:{self.affected_technology}"
        return hashlib.sha256(content.encode()).hexdigest()[:24]

    def add_history(self, action: str, details: Optional[Dict[str, Any]] = None,
                    actor: str = "system") -> None:
        self.history.append({
            "timestamp": time.monotonic(),
            "action": action,
            "details": details or {},
            "actor": actor,
        })

    def transition_status(self, new_status: FindingStatus, actor: str = "system",
                          reason: str = "") -> bool:
        """Transition to a new status. Returns True if valid."""
        # Normalize possible string statuses to FindingStatus enums
        if isinstance(new_status, str):
            new_status = FindingStatus(new_status)
        if not isinstance(self.status, FindingStatus):
            self.status = FindingStatus(self.status)
        valid_transitions = {
            FindingStatus.NEW: {FindingStatus.CONFIRMED, FindingStatus.FALSE_POSITIVE,
                               FindingStatus.ACCEPTED_RISK, FindingStatus.SUPPRESSED},
            FindingStatus.CONFIRMED: {FindingStatus.ASSIGNED, FindingStatus.FALSE_POSITIVE,
                                     FindingStatus.ACCEPTED_RISK, FindingStatus.SUPPRESSED},
            FindingStatus.ASSIGNED: {FindingStatus.IN_PROGRESS, FindingStatus.FALSE_POSITIVE,
                                    FindingStatus.ACCEPTED_RISK},
            FindingStatus.IN_PROGRESS: {FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE},
            FindingStatus.RESOLVED: {FindingStatus.VERIFIED, FindingStatus.IN_PROGRESS},
            FindingStatus.VERIFIED: {FindingStatus.CLOSED},
            FindingStatus.CLOSED: set(),
            FindingStatus.FALSE_POSITIVE: {FindingStatus.NEW},  # can reopen
            FindingStatus.ACCEPTED_RISK: {FindingStatus.NEW},
            FindingStatus.SUPPRESSED: {FindingStatus.NEW},
        }
        if new_status not in valid_transitions.get(self.status, set()):
            return False

        old_status = self.status
        self.status = new_status
        now = time.monotonic()

        if new_status == FindingStatus.RESOLVED:
            self.resolved_at = now
        elif new_status == FindingStatus.VERIFIED:
            self.verified_at = now
        elif new_status == FindingStatus.CLOSED:
            self.closed_at = now

        self.add_history("status_change", {
            "from": old_status.value,
            "to": new_status.value,
            "reason": reason,
        }, actor=actor)
        return True

    def update_observation(self) -> None:
        self.last_observed = time.monotonic()
        self.detection_count += 1


# ---------------------------------------------------------------------------
# Candidate finding
# ---------------------------------------------------------------------------

@dataclass
class CandidateFinding:
    """A candidate finding from a detection, before processing."""

    candidate_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    category: FindingCategory = FindingCategory.OTHER
    vulnerability_type: str = ""
    source_engine: str = ""
    affected_asset: str = ""
    affected_service: str = ""
    affected_endpoint: str = ""
    affected_technology: str = ""
    affected_port: Optional[int] = None
    raw_output: str = ""
    evidence: List[Evidence] = field(default_factory=list)
    initial_severity: FindingSeverity = FindingSeverity.MEDIUM
    initial_confidence: float = 0.5
    state: CandidateState = CandidateState.PENDING
    created_at: float = field(default_factory=time.monotonic)
    processed_at: Optional[float] = None
    promoted_finding_id: Optional[str] = None
    rejection_reason: str = ""

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "vulnerability_type": self.vulnerability_type,
            "source_engine": self.source_engine,
            "affected_asset": self.affected_asset,
            "affected_service": self.affected_service,
            "affected_endpoint": self.affected_endpoint,
            "affected_technology": self.affected_technology,
            "affected_port": self.affected_port,
            "raw_output": self.raw_output,
            "evidence": [e.to_dict() for e in self.evidence],
            "initial_severity": self.initial_severity.value,
            "initial_confidence": self.initial_confidence,
            "state": self.state.value,
            "created_at": self.created_at,
            "processed_at": self.processed_at,
            "promoted_finding_id": self.promoted_finding_id,
            "rejection_reason": self.rejection_reason,
        }


# ---------------------------------------------------------------------------
# Risk scoring engine
# ---------------------------------------------------------------------------

class RiskScorer:
    """Calculate risk scores for findings."""

    # severity weights
    _SEVERITY_WEIGHTS = {
        FindingSeverity.CRITICAL: 40,
        FindingSeverity.HIGH: 30,
        FindingSeverity.MEDIUM: 20,
        FindingSeverity.LOW: 10,
        FindingSeverity.INFO: 5,
    }

    # exposure weights
    _EXPOSURE_WEIGHTS = {
        ExposureLevel.INTERNET: 25,
        ExposureLevel.INTERNAL: 15,
        ExposureLevel.RESTRICTED: 5,
    }

    # asset importance weights
    _IMPORTANCE_WEIGHTS = {
        AssetImportance.CRITICAL: 20,
        AssetImportance.HIGH: 15,
        AssetImportance.MEDIUM: 10,
        AssetImportance.LOW: 5,
    }

    def score_finding(self, finding: Finding) -> float:
        """Calculate risk score (0-100) for a finding."""
        score = 0.0

        # severity component
        score += self._SEVERITY_WEIGHTS.get(finding.severity, 10)

        # exposure component
        score += self._EXPOSURE_WEIGHTS.get(finding.exposure, 15)

        # asset importance component
        score += self._IMPORTANCE_WEIGHTS.get(finding.asset_importance, 10)

        # confidence component (0-15)
        score += finding.confidence * 15

        # exploit availability bonus
        if finding.exploit_available:
            score += 10

        # detection count bonus (more detections = higher confidence)
        if finding.detection_count > 1:
            score += min(5, finding.detection_count)

        # clamp to 0-100
        score = min(100.0, max(0.0, score))
        return round(score, 1)

    def confidence_level(self, confidence: float) -> ConfidenceLevel:
        if confidence >= 0.9:
            return ConfidenceLevel.CONFIRMED
        elif confidence >= 0.6:
            return ConfidenceLevel.PROBABLE
        elif confidence >= 0.3:
            return ConfidenceLevel.POSSIBLE
        return ConfidenceLevel.WEAK

    def risk_level(self, score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 60:
            return "high"
        elif score >= 40:
            return "medium"
        elif score >= 20:
            return "low"
        return "info"


# ---------------------------------------------------------------------------
# Validation engine
# ---------------------------------------------------------------------------

class ValidationEngine:
    """Validate finding candidates before promotion."""

    def __init__(self):
        self._validators: Dict[str, Callable[[CandidateFinding], Tuple[bool, float, str]]] = {}
        self._lock = threading.RLock()

    def register_validator(self, name: str,
                           validator: Callable[[CandidateFinding], Tuple[bool, float, str]]) -> None:
        """Register a validator. Returns (passed, confidence_boost, reason)."""
        with self._lock:
            self._validators[name] = validator

    def validate(self, candidate: CandidateFinding) -> Tuple[bool, float, List[str]]:
        """Validate a candidate. Returns (passed, confidence, reasons)."""
        reasons = []
        total_boost = 0.0
        all_passed = True

        with self._lock:
            validators = dict(self._validators)

        if not validators:
            # default validation: check evidence exists
            if candidate.evidence:
                return True, candidate.initial_confidence, ["has_evidence"]
            return False, 0.0, ["no_evidence"]

        for name, validator in validators.items():
            try:
                passed, boost, reason = validator(candidate)
                if passed:
                    total_boost += boost
                    reasons.append(f"{name}: {reason}")
                else:
                    all_passed = False
                    reasons.append(f"{name}: FAILED - {reason}")
            except Exception as exc:  # noqa: BLE001
                all_passed = False
                reasons.append(f"{name}: ERROR - {exc}")

        new_confidence = min(1.0, candidate.initial_confidence + total_boost)
        return all_passed, new_confidence, reasons

    def get_validators(self) -> List[str]:
        with self._lock:
            return list(self._validators.keys())


# ---------------------------------------------------------------------------
# Deduplication engine
# ---------------------------------------------------------------------------

class DeduplicationEngine:
    """Deduplicate findings by various criteria."""

    def __init__(self):
        self._seen_keys: Set[str] = set()
        self._lock = threading.RLock()

    def is_duplicate(self, finding: Finding) -> bool:
        key = finding.dedup_key()
        with self._lock:
            if key in self._seen_keys:
                return True
            return False

    def mark_seen(self, finding: Finding) -> None:
        key = finding.dedup_key()
        with self._lock:
            self._seen_keys.add(key)

    def find_similar(self, finding: Finding, existing: List[Finding],
                     threshold: float = 0.8) -> Optional[Finding]:
        """Find a similar existing finding."""
        for ex in existing:
            if ex.dedup_key() == finding.dedup_key():
                return ex
            # check partial match (same asset + category)
            if (ex.affected_asset == finding.affected_asset and
                    ex.category == finding.category and
                    ex.vulnerability_type == finding.vulnerability_type):
                return ex
        return None

    def merge_into(self, target: Finding, source: Finding) -> None:
        """Merge source finding into target (deduplication)."""
        # merge evidence
        existing_ids = {e.evidence_id for e in target.evidence}
        for e in source.evidence:
            if e.evidence_id not in existing_ids:
                target.evidence.append(e)
        # merge source engines
        for engine in source.source_engines:
            if engine not in target.source_engines:
                target.source_engines.append(engine)
        # update detection count
        target.detection_count += source.detection_count
        # update last observed
        if source.last_observed > target.last_observed:
            target.last_observed = source.last_observed
        # merge tags
        for tag in source.tags:
            if tag not in target.tags:
                target.tags.append(tag)
        # merge endpoints if different
        if source.affected_endpoint and source.affected_endpoint != target.affected_endpoint:
            if source.affected_endpoint not in [e.get("endpoint") for e in target.history if e.get("action") == "endpoint_merged"]:
                target.add_history("endpoint_merged", {"endpoint": source.affected_endpoint})
        target.add_history("merged", {"source_finding": source.finding_id})

    def reset(self) -> None:
        with self._lock:
            self._seen_keys.clear()


# ---------------------------------------------------------------------------
# Finding pipeline
# ---------------------------------------------------------------------------

class FindingPipeline:
    """Process candidate findings into confirmed findings."""

    def __init__(self, risk_scorer: Optional[RiskScorer] = None,
                 validation_engine: Optional[ValidationEngine] = None,
                 dedup_engine: Optional[DeduplicationEngine] = None):
        self.risk_scorer = risk_scorer or RiskScorer()
        self.validation_engine = validation_engine or ValidationEngine()
        self.dedup_engine = dedup_engine or DeduplicationEngine()
        self._lock = threading.RLock()
        self._candidates: Dict[str, CandidateFinding] = {}
        self._findings: Dict[str, Finding] = {}
        self._listeners: List[Callable[[Finding], None]] = []

    # -- candidate management --

    def submit_candidate(self, candidate: CandidateFinding) -> str:
        """Submit a candidate finding for processing."""
        with self._lock:
            self._candidates[candidate.candidate_id] = candidate
        logger.info("candidate submitted: %s (%s)", candidate.candidate_id, candidate.title)
        return candidate.candidate_id

    def process_candidate(self, candidate_id: str,
                          existing_findings: Optional[List[Finding]] = None) -> Optional[Finding]:
        """Process a candidate into a finding. Returns finding or None."""
        with self._lock:
            candidate = self._candidates.get(candidate_id)
        if candidate is None:
            return None

        candidate.state = CandidateState.PROCESSING
        candidate.processed_at = time.monotonic()

        # validate
        passed, confidence, reasons = self.validation_engine.validate(candidate)
        if not passed:
            candidate.state = CandidateState.REJECTED
            candidate.rejection_reason = "; ".join(reasons)
            logger.info("candidate rejected: %s (%s)", candidate_id, candidate.rejection_reason)
            return None

        # build finding
        finding = Finding(
            title=candidate.title,
            description=candidate.description,
            category=candidate.category,
            vulnerability_type=candidate.vulnerability_type,
            affected_asset=candidate.affected_asset,
            affected_service=candidate.affected_service,
            affected_endpoint=candidate.affected_endpoint,
            affected_technology=candidate.affected_technology,
            affected_port=candidate.affected_port,
            severity=candidate.initial_severity,
            confidence=confidence,
            evidence=list(candidate.evidence),
            source_engines=[candidate.source_engine] if candidate.source_engine else [],
        )

        # set confidence level
        finding.confidence_level = self.risk_scorer.confidence_level(confidence)

        # check dedup
        existing = existing_findings or list(self._findings.values())
        similar = self.dedup_engine.find_similar(finding, existing)
        if similar is not None:
            self.dedup_engine.merge_into(similar, finding)
            similar.update_observation()
            similar.risk_score = self.risk_scorer.score_finding(similar)
            candidate.state = CandidateState.DUPLICATE
            candidate.promoted_finding_id = similar.finding_id
            logger.info("candidate merged into existing: %s -> %s", candidate_id, similar.finding_id)
            return similar

        # calculate risk score
        finding.risk_score = self.risk_scorer.score_finding(finding)

        # set status based on validation
        if passed:
            finding.status = FindingStatus.CONFIRMED
            finding.validation_state = ValidationState.VALIDATED
        else:
            finding.status = FindingStatus.NEW
            finding.validation_state = ValidationState.UNVALIDATED

        finding.add_history("created", {
            "candidate_id": candidate_id,
            "validation_reasons": reasons,
        })

        # store finding
        with self._lock:
            self._findings[finding.finding_id] = finding
            self.dedup_engine.mark_seen(finding)

        candidate.state = CandidateState.PROMOTED
        candidate.promoted_finding_id = finding.finding_id

        # notify listeners
        for cb in self._listeners:
            try:
                cb(finding)
            except Exception as exc:  # noqa: BLE001
                logger.error("finding listener failed: %s", exc)

        logger.info("finding created: %s (risk=%.1f)", finding.finding_id, finding.risk_score)
        return finding

    def process_all_pending(self, existing_findings: Optional[List[Finding]] = None) -> List[Finding]:
        """Process all pending candidates."""
        with self._lock:
            pending = [c for c in self._candidates.values() if c.state == CandidateState.PENDING]
        results = []
        for c in pending:
            f = self.process_candidate(c.candidate_id, existing_findings)
            if f:
                results.append(f)
        return results

    # -- finding management --

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with self._lock:
            return self._findings.get(finding_id)

    def list_findings(self, status: Optional[FindingStatus] = None,
                      severity: Optional[FindingSeverity] = None,
                      category: Optional[FindingCategory] = None,
                      asset: Optional[str] = None,
                      min_risk: Optional[float] = None) -> List[Finding]:
        with self._lock:
            results = list(self._findings.values())
        if status:
            results = [f for f in results if f.status == status]
        if severity:
            results = [f for f in results if f.severity == severity]
        if category:
            results = [f for f in results if f.category == category]
        if asset:
            results = [f for f in results if f.affected_asset == asset]
        if min_risk is not None:
            results = [f for f in results if f.risk_score >= min_risk]
        return results

    def update_finding(self, finding_id: str, updates: Dict[str, Any],
                       actor: str = "system") -> bool:
        with self._lock:
            finding = self._findings.get(finding_id)
        if finding is None:
            return False
        for key, value in updates.items():
            if hasattr(finding, key):
                old = getattr(finding, key)
                setattr(finding, key, value)
                finding.add_history("updated", {"field": key, "old": old, "new": value}, actor=actor)
        # recalculate risk score
        finding.risk_score = self.risk_scorer.score_finding(finding)
        finding.confidence_level = self.risk_scorer.confidence_level(finding.confidence)
        return True

    def transition_finding(self, finding_id: str, new_status: FindingStatus,
                           actor: str = "system", reason: str = "") -> bool:
        with self._lock:
            finding = self._findings.get(finding_id)
        if finding is None:
            return False
        ok = finding.transition_status(new_status, actor=actor, reason=reason)
        if ok:
            # handle false positive
            if new_status == FindingStatus.FALSE_POSITIVE:
                finding.false_positive_reason = reason
            elif new_status == FindingStatus.ACCEPTED_RISK:
                finding.accepted_risk_reason = reason
        return ok

    def add_evidence(self, finding_id: str, evidence: Evidence) -> bool:
        with self._lock:
            finding = self._findings.get(finding_id)
        if finding is None:
            return False
        finding.evidence.append(evidence)
        finding.add_history("evidence_added", {"evidence_id": evidence.evidence_id})
        finding.risk_score = self.risk_scorer.score_finding(finding)
        return True

    def mark_false_positive(self, finding_id: str, reason: str, actor: str = "system") -> bool:
        return self.transition_finding(finding_id, FindingStatus.FALSE_POSITIVE, actor=actor, reason=reason)

    def accept_risk(self, finding_id: str, reason: str, actor: str = "system") -> bool:
        return self.transition_finding(finding_id, FindingStatus.ACCEPTED_RISK, actor=actor, reason=reason)

    def suppress(self, finding_id: str, until: Optional[float] = None, actor: str = "system") -> bool:
        with self._lock:
            finding = self._findings.get(finding_id)
        if finding is None:
            return False
        finding.suppressed_until = until
        return self.transition_finding(finding_id, FindingStatus.SUPPRESSED, actor=actor, reason="suppressed")

    def delete_finding(self, finding_id: str) -> bool:
        with self._lock:
            if finding_id in self._findings:
                del self._findings[finding_id]
                return True
            return False

    # -- listeners --

    def on_finding_created(self, callback: Callable[[Finding], None]) -> None:
        with self._lock:
            self._listeners.append(callback)

    # -- correlation --

    def correlate_findings(self) -> List[Tuple[str, str, str]]:
        """Find correlations between findings. Returns list of (finding1_id, finding2_id, reason)."""
        correlations = []
        with self._lock:
            findings = list(self._findings.values())
        for i, f1 in enumerate(findings):
            for f2 in findings[i + 1:]:
                # same asset, different categories = potential correlation
                if f1.affected_asset == f2.affected_asset and f1.category != f2.category:
                    correlations.append((f1.finding_id, f2.finding_id, "same_asset_different_category"))
                # same technology
                if (f1.affected_technology and f1.affected_technology == f2.affected_technology
                        and f1.finding_id != f2.finding_id):
                    correlations.append((f1.finding_id, f2.finding_id, "same_technology"))
                # CVE overlap
                if f1.cve_ids and f2.cve_ids and set(f1.cve_ids) & set(f2.cve_ids):
                    correlations.append((f1.finding_id, f2.finding_id, "shared_cve"))
        return correlations

    # -- statistics --

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            findings = list(self._findings.values())
            candidates = list(self._candidates.values())

        severity_counts = {s.value: 0 for s in FindingSeverity}
        status_counts = {s.value: 0 for s in FindingStatus}
        category_counts = {}
        for f in findings:
            severity_counts[f.severity.value] += 1
            status_counts[f.status.value] += 1
            category_counts[f.category.value] = category_counts.get(f.category.value, 0) + 1

        total_risk = sum(f.risk_score for f in findings)
        avg_risk = total_risk / len(findings) if findings else 0.0

        open_findings = [f for f in findings if f.status in (
            FindingStatus.NEW, FindingStatus.CONFIRMED, FindingStatus.ASSIGNED, FindingStatus.IN_PROGRESS
        )]

        return {
            "total_findings": len(findings),
            "total_candidates": len(candidates),
            "pending_candidates": sum(1 for c in candidates if c.state == CandidateState.PENDING),
            "severity_distribution": severity_counts,
            "status_distribution": status_counts,
            "category_distribution": category_counts,
            "average_risk_score": round(avg_risk, 1),
            "max_risk_score": max((f.risk_score for f in findings), default=0.0),
            "open_findings": len(open_findings),
            "resolved_findings": status_counts.get(FindingStatus.RESOLVED.value, 0),
            "false_positives": status_counts.get(FindingStatus.FALSE_POSITIVE.value, 0),
            "accepted_risks": status_counts.get(FindingStatus.ACCEPTED_RISK.value, 0),
            "critical_open": sum(1 for f in open_findings if f.severity == FindingSeverity.CRITICAL),
            "high_open": sum(1 for f in open_findings if f.severity == FindingSeverity.HIGH),
        }

    def get_dashboard(self) -> Dict[str, Any]:
        """Get findings dashboard data."""
        with self._lock:
            findings = list(self._findings.values())

        open_findings = [f for f in findings if f.status in (
            FindingStatus.NEW, FindingStatus.CONFIRMED, FindingStatus.ASSIGNED, FindingStatus.IN_PROGRESS
        )]

        # top risk findings
        top_risk = sorted(open_findings, key=lambda f: f.risk_score, reverse=True)[:10]

        # recent changes (last 10 status changes)
        recent = []
        for f in findings:
            if f.history:
                last = f.history[-1]
                recent.append({
                    "finding_id": f.finding_id,
                    "title": f.title,
                    "action": last["action"],
                    "timestamp": last["timestamp"],
                })
        recent.sort(key=lambda x: x["timestamp"], reverse=True)
        recent = recent[:10]

        # trends by asset
        asset_counts = {}
        for f in open_findings:
            asset_counts[f.affected_asset] = asset_counts.get(f.affected_asset, 0) + 1

        return {
            "overview": self.get_stats(),
            "top_risk_findings": [f.to_dict() for f in top_risk],
            "recent_changes": recent,
            "findings_by_asset": asset_counts,
            "critical_findings": [f.to_dict() for f in open_findings
                                  if f.severity == FindingSeverity.CRITICAL],
        }

    # -- bulk operations --

    def bulk_transition(self, finding_ids: List[str], new_status: FindingStatus,
                        actor: str = "system", reason: str = "") -> Dict[str, bool]:
        results = {}
        for fid in finding_ids:
            results[fid] = self.transition_finding(fid, new_status, actor=actor, reason=reason)
        return results

    def bulk_delete(self, finding_ids: List[str]) -> int:
        count = 0
        for fid in finding_ids:
            if self.delete_finding(fid):
                count += 1
        return count

    # -- export --

    def export_findings(self, format: str = "json") -> str:
        with self._lock:
            findings = [f.to_dict() for f in self._findings.values()]
        if format == "json":
            return json.dumps(findings, indent=2, default=str)
        # CSV
        if format == "csv":
            import csv, io
            output = io.StringIO()
            if findings:
                writer = csv.DictWriter(output, fieldnames=findings[0].keys())
                writer.writeheader()
                for f in findings:
                    # flatten evidence
                    row = dict(f)
                    row["evidence"] = json.dumps(row["evidence"])
                    writer.writerow(row)
            return output.getvalue()
        return json.dumps(findings, indent=2, default=str)

    # -- history tracking --

    def get_finding_history(self, finding_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            finding = self._findings.get(finding_id)
        if finding is None:
            return []
        return list(finding.history)


# ---------------------------------------------------------------------------
# Finding enrichment
# ---------------------------------------------------------------------------

class FindingEnricher:
    """Enrich findings with external intelligence (CVE, references, etc.)."""

    def __init__(self):
        self._enrichers: Dict[str, Callable[[Finding], Dict[str, Any]]] = {}
        self._lock = threading.RLock()

    def register_enricher(self, name: str, enricher: Callable[[Finding], Dict[str, Any]]) -> None:
        with self._lock:
            self._enrichers[name] = enricher

    def enrich(self, finding: Finding) -> Finding:
        with self._lock:
            enrichers = dict(self._enrichers)
        for name, enricher in enrichers.items():
            try:
                data = enricher(finding)
                if "remediation" in data:
                    finding.remediation = data["remediation"]
                if "references" in data:
                    finding.references.extend(data["references"])
                if "cve_ids" in data:
                    for cve in data["cve_ids"]:
                        if cve not in finding.cve_ids:
                            finding.cve_ids.append(cve)
                if "exploit_available" in data:
                    finding.exploit_available = data["exploit_available"]
                if "impact" in data:
                    finding.impact = data["impact"]
            except Exception as exc:  # noqa: BLE001
                logger.error("enricher %s failed: %s", name, exc)
        return finding

    def get_enrichers(self) -> List[str]:
        with self._lock:
            return list(self._enrichers.keys())


# ---------------------------------------------------------------------------
# Remediation tracker
# ---------------------------------------------------------------------------

class RemediationTracker:
    """Track remediation progress for findings."""

    def __init__(self, pipeline: FindingPipeline):
        self.pipeline = pipeline

    def start_remediation(self, finding_id: str, assigned_to: str = "") -> bool:
        finding = self.pipeline.get_finding(finding_id)
        if finding is None:
            return False
        finding.remediation_status = "in_progress"
        if assigned_to:
            finding.assigned_to = assigned_to
        finding.transition_status(FindingStatus.IN_PROGRESS, actor=assigned_to or "system",
                                 reason="remediation started")
        return True

    def complete_remediation(self, finding_id: str, notes: str = "") -> bool:
        finding = self.pipeline.get_finding(finding_id)
        if finding is None:
            return False
        finding.remediation_status = "completed"
        finding.remediation_notes = notes
        finding.transition_status(FindingStatus.RESOLVED, actor="system",
                                 reason="remediation completed")
        return True

    def verify_remediation(self, finding_id: str, verified_by: str = "") -> bool:
        finding = self.pipeline.get_finding(finding_id)
        if finding is None:
            return False
        finding.transition_status(FindingStatus.VERIFIED, actor=verified_by or "system",
                                 reason="remediation verified")
        return True

    def close_finding(self, finding_id: str, closed_by: str = "") -> bool:
        finding = self.pipeline.get_finding(finding_id)
        if finding is None:
            return False
        finding.transition_status(FindingStatus.CLOSED, actor=closed_by or "system",
                                 reason="finding closed")
        return True

    def reopen_finding(self, finding_id: str, reason: str = "") -> bool:
        finding = self.pipeline.get_finding(finding_id)
        if finding is None:
            return False
        if finding.status in (FindingStatus.CLOSED, FindingStatus.VERIFIED, FindingStatus.RESOLVED):
            finding.transition_status(FindingStatus.NEW, actor="system", reason=reason or "reopened")
            finding.remediation_status = "not_started"
            return True
        return False

    def get_remediation_stats(self) -> Dict[str, Any]:
        findings = self.pipeline.list_findings()
        total = len(findings)
        not_started = sum(1 for f in findings if f.remediation_status == "not_started")
        in_progress = sum(1 for f in findings if f.remediation_status == "in_progress")
        completed = sum(1 for f in findings if f.remediation_status == "completed")
        return {
            "total": total,
            "not_started": not_started,
            "in_progress": in_progress,
            "completed": completed,
            "completion_rate": round(completed / total * 100, 1) if total > 0 else 0.0,
        }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_finding_pipeline() -> FindingPipeline:
    return FindingPipeline()


def create_risk_scorer() -> RiskScorer:
    return RiskScorer()


def create_validation_engine() -> ValidationEngine:
    return ValidationEngine()


def create_dedup_engine() -> DeduplicationEngine:
    return DeduplicationEngine()


def create_finding_enricher() -> FindingEnricher:
    return FindingEnricher()


def create_remediation_tracker(pipeline: FindingPipeline) -> RemediationTracker:
    return RemediationTracker(pipeline)


__all__ = [
    "FindingStatus", "FindingSeverity", "FindingCategory", "ValidationState",
    "ConfidenceLevel", "AssetImportance", "ExposureLevel", "CandidateState",
    "Evidence", "Finding", "CandidateFinding",
    "RiskScorer", "ValidationEngine", "DeduplicationEngine",
    "FindingPipeline", "FindingEnricher", "RemediationTracker",
    "create_finding_pipeline", "create_risk_scorer", "create_validation_engine",
    "create_dedup_engine", "create_finding_enricher", "create_remediation_tracker",
]
