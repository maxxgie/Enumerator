"""Validation and Verification Engine Layer.

Transforms uncertain detections into verified intelligence. Reduces false
positives, improves confidence, and ensures findings are reliable.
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

logger = logging.getLogger("enumerator.infra.validation")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ValidationType(str, Enum):
    ASSET = "asset"
    SERVICE = "service"
    TECHNOLOGY = "technology"
    VULNERABILITY = "vulnerability"
    EVIDENCE = "evidence"
    CUSTOM = "custom"


class ValidationResult(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    PARTIAL = "partial"
    ERROR = "error"
    SKIPPED = "skipped"


class ValidationPriority(int, Enum):
    IMMEDIATE = 0
    HIGH = 1
    NORMAL = 2
    LOW = 3


class ValidationStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Validation rule
# ---------------------------------------------------------------------------

@dataclass
class ValidationRule:
    """A single validation rule."""

    rule_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    validation_type: ValidationType = ValidationType.CUSTOM
    weight: float = 1.0  # importance weight
    required: bool = False  # if True, failure fails entire validation
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "description": self.description,
            "validation_type": self.validation_type.value,
            "weight": self.weight,
            "required": self.required,
            "enabled": self.enabled,
        }


# ---------------------------------------------------------------------------
# Validation evidence
# ---------------------------------------------------------------------------

@dataclass
class ValidationEvidence:
    """Evidence produced by a validation attempt."""

    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    validator_name: str = ""
    rule_name: str = ""
    data: str = ""
    source: str = ""
    confidence_impact: float = 0.0
    collected_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "validator_name": self.validator_name,
            "rule_name": self.rule_name,
            "data": self.data,
            "source": self.source,
            "confidence_impact": self.confidence_impact,
            "collected_at": self.collected_at,
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Validation attempt record
# ---------------------------------------------------------------------------

@dataclass
class ValidationAttempt:
    """Record of a validation attempt."""

    attempt_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    validator_name: str = ""
    validation_type: ValidationType = ValidationType.CUSTOM
    target_id: str = ""  # finding or candidate ID
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    result: ValidationResult = ValidationResult.PASSED
    confidence_before: float = 0.0
    confidence_after: float = 0.0
    confidence_delta: float = 0.0
    evidence: List[ValidationEvidence] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "attempt_id": self.attempt_id,
            "validator_name": self.validator_name,
            "validation_type": self.validation_type.value,
            "target_id": self.target_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result.value,
            "confidence_before": self.confidence_before,
            "confidence_after": self.confidence_after,
            "confidence_delta": self.confidence_delta,
            "evidence": [e.to_dict() for e in self.evidence],
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    def duration(self) -> float:
        if self.completed_at:
            return self.completed_at - self.started_at
        return time.monotonic() - self.started_at


# ---------------------------------------------------------------------------
# Validator interface
# ---------------------------------------------------------------------------

class Validator:
    """Base class for all validators."""

    def __init__(self, name: str, validation_type: ValidationType,
                 description: str = "", weight: float = 1.0):
        self.name = name
        self.validation_type = validation_type
        self.description = description
        self.weight = weight
        self._enabled = True

    @property
    def enabled(self) -> bool:
        return self._enabled

    def enable(self) -> None:
        self._enabled = True

    def disable(self) -> None:
        self._enabled = False

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        """Validate a target. Returns (result, confidence_boost, evidence_list)."""
        raise NotImplementedError

    def get_info(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.validation_type.value,
            "description": self.description,
            "weight": self.weight,
            "enabled": self._enabled,
        }


# ---------------------------------------------------------------------------
# Built-in validators
# ---------------------------------------------------------------------------

class AssetValidator(Validator):
    """Validate assets: existence, reachability, scope."""

    def __init__(self):
        super().__init__("asset_validator", ValidationType.ASSET,
                         "Validates asset existence and reachability", weight=1.0)

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        evidence = []
        ctx = context or {}
        boost = 0.0

        # Check asset exists
        asset_name = getattr(target, "affected_asset", str(target))
        dns_exists = ctx.get("dns_exists", False)
        http_reachable = ctx.get("http_reachable", False)
        in_scope = ctx.get("in_scope", True)

        if dns_exists:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="dns_check",
                data=f"DNS resolution succeeded for {asset_name}",
                source="dns", confidence_impact=0.15,
            ))
        else:
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="dns_check",
                data=f"DNS resolution failed for {asset_name}",
                source="dns", confidence_impact=-0.1,
            ))

        if http_reachable:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="http_check",
                data=f"HTTP endpoint reachable for {asset_name}",
                source="http", confidence_impact=0.2,
            ))

        if in_scope:
            boost += 0.1
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="scope_check",
                data=f"Asset {asset_name} is in target scope",
                source="scope", confidence_impact=0.1,
            ))
        else:
            boost -= 0.3
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="scope_check",
                data=f"Asset {asset_name} is NOT in target scope",
                source="scope", confidence_impact=-0.3,
            ))

        if boost >= 0.3:
            result = ValidationResult.PASSED
        elif boost >= 0.1:
            result = ValidationResult.PARTIAL
        else:
            result = ValidationResult.FAILED

        return result, boost, evidence


class ServiceValidator(Validator):
    """Validate services: port availability, identity, version."""

    def __init__(self):
        super().__init__("service_validator", ValidationType.SERVICE,
                         "Validates service identity and version", weight=1.0)

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        evidence = []
        ctx = context or {}
        boost = 0.0

        port_open = ctx.get("port_open", False)
        service_identified = ctx.get("service_identified", False)
        version_confirmed = ctx.get("version_confirmed", False)
        externally_reachable = ctx.get("externally_reachable", False)

        if port_open:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="port_check",
                data=f"Port {ctx.get('port', '?')} is open",
                source="port_scan", confidence_impact=0.15,
            ))

        if service_identified:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="service_id",
                data=f"Service identified: {ctx.get('service_name', 'unknown')}",
                source="banner", confidence_impact=0.2,
            ))

        if version_confirmed:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="version_check",
                data=f"Version confirmed: {ctx.get('version', 'unknown')}",
                source="fingerprint", confidence_impact=0.2,
            ))

        if externally_reachable:
            boost += 0.1
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="exposure_check",
                data="Service is externally reachable",
                source="exposure", confidence_impact=0.1,
            ))

        if boost >= 0.4:
            result = ValidationResult.PASSED
        elif boost >= 0.2:
            result = ValidationResult.PARTIAL
        else:
            result = ValidationResult.FAILED

        return result, boost, evidence


class TechnologyValidator(Validator):
    """Validate technology detection: headers, files, fingerprints."""

    def __init__(self):
        super().__init__("technology_validator", ValidationType.TECHNOLOGY,
                         "Validates technology detection accuracy", weight=1.0)

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        evidence = []
        ctx = context or {}
        boost = 0.0

        indicators = ctx.get("indicators", [])
        header_match = ctx.get("header_match", False)
        file_match = ctx.get("file_match", False)
        js_match = ctx.get("js_match", False)
        fingerprint_match = ctx.get("fingerprint_match", False)

        # Multiple indicators increase confidence
        indicator_count = len(indicators)
        if indicator_count >= 3:
            boost += 0.3
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="multi_indicator",
                data=f"Multiple indicators found ({indicator_count}): {', '.join(indicators)}",
                source="multi", confidence_impact=0.3,
            ))
        elif indicator_count >= 1:
            boost += 0.1 * indicator_count
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="single_indicator",
                data=f"Indicator found: {', '.join(indicators)}",
                source="single", confidence_impact=0.1 * indicator_count,
            ))

        if header_match:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="header_match",
                data="Technology detected via HTTP headers",
                source="headers", confidence_impact=0.15,
            ))

        if file_match:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="file_match",
                data="Technology detected via file paths",
                source="files", confidence_impact=0.15,
            ))

        if js_match:
            boost += 0.1
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="js_match",
                data="Technology detected via JavaScript",
                source="javascript", confidence_impact=0.1,
            ))

        if fingerprint_match:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="fingerprint_match",
                data="Technology fingerprint matched",
                source="fingerprint", confidence_impact=0.2,
            ))

        if boost >= 0.5:
            result = ValidationResult.PASSED
        elif boost >= 0.2:
            result = ValidationResult.PARTIAL
        else:
            result = ValidationResult.FAILED

        return result, boost, evidence


class VulnerabilityValidator(Validator):
    """Validate vulnerability findings: existence, component, severity."""

    def __init__(self):
        super().__init__("vulnerability_validator", ValidationType.VULNERABILITY,
                         "Validates vulnerability existence and severity", weight=1.0)

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        evidence = []
        ctx = context or {}
        boost = 0.0

        version_affected = ctx.get("version_affected", False)
        component_present = ctx.get("component_present", False)
        poc_available = ctx.get("poc_available", False)
        config_vulnerable = ctx.get("config_vulnerable", False)
        multiple_sources = ctx.get("multiple_sources", False)

        if version_affected:
            boost += 0.25
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="version_check",
                data="Affected version confirmed",
                source="version", confidence_impact=0.25,
            ))

        if component_present:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="component_check",
                data="Vulnerable component is present",
                source="component", confidence_impact=0.2,
            ))

        if poc_available:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="poc_check",
                data="Proof of concept available",
                source="poc", confidence_impact=0.2,
            ))

        if config_vulnerable:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="config_check",
                data="Vulnerable configuration confirmed",
                source="config", confidence_impact=0.15,
            ))

        if multiple_sources:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="multi_source",
                data="Multiple detection sources agree",
                source="correlation", confidence_impact=0.15,
            ))

        if boost >= 0.5:
            result = ValidationResult.PASSED
        elif boost >= 0.25:
            result = ValidationResult.PARTIAL
        else:
            result = ValidationResult.FAILED

        return result, boost, evidence


class EvidenceValidator(Validator):
    """Validate evidence quality and consistency."""

    def __init__(self):
        super().__init__("evidence_validator", ValidationType.EVIDENCE,
                         "Validates evidence quality and consistency", weight=0.8)

    def validate(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[ValidationResult, float, List[ValidationEvidence]]:
        evidence = []
        ctx = context or {}
        boost = 0.0

        evidence_count = ctx.get("evidence_count", 0)
        has_request = ctx.get("has_request", False)
        has_response = ctx.get("has_response", False)
        has_fingerprint = ctx.get("has_fingerprint", False)
        evidence_consistent = ctx.get("evidence_consistent", True)

        if evidence_count >= 3:
            boost += 0.2
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="evidence_count",
                data=f"Multiple evidence sources ({evidence_count})",
                source="count", confidence_impact=0.2,
            ))
        elif evidence_count >= 1:
            boost += 0.05 * evidence_count
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="evidence_count",
                data=f"Evidence sources: {evidence_count}",
                source="count", confidence_impact=0.05 * evidence_count,
            ))

        if has_request and has_response:
            boost += 0.15
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="request_response",
                data="Request/response pair available",
                source="http", confidence_impact=0.15,
            ))

        if has_fingerprint:
            boost += 0.1
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="fingerprint",
                data="Fingerprint evidence available",
                source="fingerprint", confidence_impact=0.1,
            ))

        if not evidence_consistent:
            boost -= 0.3
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="consistency",
                data="Evidence is inconsistent",
                source="consistency", confidence_impact=-0.3,
            ))
        else:
            boost += 0.1
            evidence.append(ValidationEvidence(
                validator_name=self.name, rule_name="consistency",
                data="Evidence is consistent",
                source="consistency", confidence_impact=0.1,
            ))

        if boost >= 0.4:
            result = ValidationResult.PASSED
        elif boost >= 0.15:
            result = ValidationResult.PARTIAL
        else:
            result = ValidationResult.FAILED

        return result, boost, evidence


# ---------------------------------------------------------------------------
# Confidence engine
# ---------------------------------------------------------------------------

class ConfidenceEngine:
    """Dynamic confidence scoring based on validation results."""

    def __init__(self):
        self._base_weights = {
            "detection_source": 0.3,
            "evidence_quality": 0.3,
            "validation_result": 0.4,
        }

    def calculate(self, initial_confidence: float,
                  validation_results: List[Tuple[ValidationResult, float, List[ValidationEvidence]]],
                  source_count: int = 1) -> float:
        """Calculate final confidence from validation results."""
        # Start with initial confidence
        confidence = initial_confidence

        # Source count bonus
        if source_count > 1:
            source_bonus = min(0.15, (source_count - 1) * 0.05)
            confidence += source_bonus

        # Apply validation results
        total_boost = 0.0
        total_penalty = 0.0
        passed_count = 0
        failed_count = 0

        for result, boost, evidence_list in validation_results:
            if result == ValidationResult.PASSED:
                passed_count += 1
                total_boost += boost
            elif result == ValidationResult.PARTIAL:
                total_boost += boost * 0.5
            elif result == ValidationResult.FAILED:
                failed_count += 1
                total_penalty += abs(boost) * 0.5
            elif result == ValidationResult.ERROR:
                total_penalty += 0.1

        # Apply boosts and penalties
        confidence += total_boost
        confidence -= total_penalty

        # Multi-validator agreement bonus
        if passed_count >= 2:
            confidence += 0.05 * (passed_count - 1)

        # Failure penalty
        if failed_count > 0 and passed_count == 0:
            confidence *= 0.5

        # Clamp
        confidence = min(1.0, max(0.0, confidence))
        return round(confidence, 3)

    def confidence_level(self, confidence: float) -> str:
        if confidence >= 0.9:
            return "confirmed"
        elif confidence >= 0.6:
            return "probable"
        elif confidence >= 0.3:
            return "possible"
        return "weak"

    def merge_confidence(self, confidences: List[float]) -> float:
        """Merge multiple confidence scores (e.g., from multiple engines)."""
        if not confidences:
            return 0.0
        if len(confidences) == 1:
            return confidences[0]
        # Weighted average with agreement bonus
        avg = sum(confidences) / len(confidences)
        # Agreement bonus: if all are high, boost
        if all(c >= 0.7 for c in confidences):
            avg = min(1.0, avg + 0.05 * len(confidences))
        return round(avg, 3)


# ---------------------------------------------------------------------------
# Validation queue
# ---------------------------------------------------------------------------

@dataclass
class ValidationJob:
    """A job in the validation queue."""

    job_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: Any = None
    target_id: str = ""
    validation_types: List[ValidationType] = field(default_factory=list)
    priority: ValidationPriority = ValidationPriority.NORMAL
    status: ValidationStatus = ValidationStatus.QUEUED
    submitted_at: float = field(default_factory=time.monotonic)
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[ValidationResult] = None
    confidence_before: float = 0.0
    confidence_after: float = 0.0
    attempts: List[ValidationAttempt] = field(default_factory=list)
    context: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "job_id": self.job_id,
            "target_id": self.target_id,
            "validation_types": [v.value for v in self.validation_types],
            "priority": self.priority.value,
            "status": self.status.value,
            "submitted_at": self.submitted_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result": self.result.value if self.result else None,
            "confidence_before": self.confidence_before,
            "confidence_after": self.confidence_after,
            "attempts": [a.to_dict() for a in self.attempts],
            "metadata": dict(self.metadata),
        }


class ValidationQueue:
    """Priority queue for validation jobs."""

    def __init__(self, max_size: int = 10000):
        self.max_size = max_size
        self._jobs: List[ValidationJob] = []
        self._lock = threading.RLock()

    def enqueue(self, job: ValidationJob) -> bool:
        with self._lock:
            if len(self._jobs) >= self.max_size:
                return False
            self._jobs.append(job)
            # sort by priority
            self._jobs.sort(key=lambda j: (j.priority.value, j.submitted_at))
            return True

    def dequeue(self) -> Optional[ValidationJob]:
        with self._lock:
            if not self._jobs:
                return None
            # find highest priority queued job
            for i, job in enumerate(self._jobs):
                if job.status == ValidationStatus.QUEUED:
                    job.status = ValidationStatus.RUNNING
                    job.started_at = time.monotonic()
                    return self._jobs.pop(i)
            return None

    def peek(self) -> Optional[ValidationJob]:
        with self._lock:
            for job in self._jobs:
                if job.status == ValidationStatus.QUEUED:
                    return job
            return None

    def get_job(self, job_id: str) -> Optional[ValidationJob]:
        with self._lock:
            for job in self._jobs:
                if job.job_id == job_id:
                    return job
            return None

    def size(self) -> int:
        with self._lock:
            return len([j for j in self._jobs if j.status == ValidationStatus.QUEUED])

    def total(self) -> int:
        with self._lock:
            return len(self._jobs)

    def cancel(self, job_id: str) -> bool:
        with self._lock:
            for job in self._jobs:
                if job.job_id == job_id and job.status == ValidationStatus.QUEUED:
                    job.status = ValidationStatus.CANCELLED
                    return True
            return False

    def get_all(self, status: Optional[ValidationStatus] = None) -> List[ValidationJob]:
        with self._lock:
            if status:
                return [j for j in self._jobs if j.status == status]
            return list(self._jobs)

    def clear_completed(self) -> int:
        with self._lock:
            before = len(self._jobs)
            self._jobs = [j for j in self._jobs if j.status not in (
                ValidationStatus.COMPLETED, ValidationStatus.FAILED, ValidationStatus.CANCELLED
            )]
            return before - len(self._jobs)


# ---------------------------------------------------------------------------
# Validation engine (orchestrator)
# ---------------------------------------------------------------------------

class ValidationEngineLayer:
    """Central validation orchestrator."""

    def __init__(self):
        self._validators: Dict[str, Validator] = {}
        self._queue = ValidationQueue()
        self._confidence_engine = ConfidenceEngine()
        self._lock = threading.RLock()
        self._listeners: List[Callable[[ValidationJob], None]] = []
        self._history: List[ValidationAttempt] = []
        self._max_history = 10000

        # register built-in validators
        self.register_validator(AssetValidator())
        self.register_validator(ServiceValidator())
        self.register_validator(TechnologyValidator())
        self.register_validator(VulnerabilityValidator())
        self.register_validator(EvidenceValidator())

    def register_validator(self, validator: Validator) -> None:
        with self._lock:
            self._validators[validator.name] = validator
        logger.info("validator registered: %s (%s)", validator.name, validator.validation_type.value)

    def unregister_validator(self, name: str) -> bool:
        with self._lock:
            if name in self._validators:
                del self._validators[name]
                return True
            return False

    def get_validator(self, name: str) -> Optional[Validator]:
        with self._lock:
            return self._validators.get(name)

    def list_validators(self, validation_type: Optional[ValidationType] = None) -> List[Dict[str, Any]]:
        with self._lock:
            validators = list(self._validators.values())
        if validation_type:
            validators = [v for v in validators if v.validation_type == validation_type]
        return [v.get_info() for v in validators]

    def enable_validator(self, name: str) -> bool:
        with self._lock:
            v = self._validators.get(name)
        if v:
            v.enable()
            return True
        return False

    def disable_validator(self, name: str) -> bool:
        with self._lock:
            v = self._validators.get(name)
        if v:
            v.disable()
            return True
        return False

    # -- job management --

    def submit_job(self, target: Any, target_id: str = "",
                   validation_types: Optional[List[ValidationType]] = None,
                   priority: ValidationPriority = ValidationPriority.NORMAL,
                   confidence_before: float = 0.5,
                   context: Optional[Dict[str, Any]] = None,
                   metadata: Optional[Dict[str, Any]] = None) -> str:
        """Submit a validation job. Returns job_id."""
        job = ValidationJob(
            target=target,
            target_id=target_id,
            validation_types=validation_types or [ValidationType.VULNERABILITY],
            priority=priority,
            confidence_before=confidence_before,
            context=context or {},
            metadata=metadata or {},
        )
        if self._queue.enqueue(job):
            logger.info("validation job submitted: %s (types=%s, priority=%s)",
                        job.job_id, [v.value for v in job.validation_types], priority.value)
            return job.job_id
        logger.warning("validation queue full, job rejected")
        return ""

    def get_job(self, job_id: str) -> Optional[ValidationJob]:
        return self._queue.get_job(job_id)

    def cancel_job(self, job_id: str) -> bool:
        return self._queue.cancel(job_id)

    # -- validation execution --

    def validate(self, target: Any, validation_types: Optional[List[ValidationType]] = None,
                context: Optional[Dict[str, Any]] = None,
                confidence_before: float = 0.5,
                source_count: int = 1) -> Tuple[ValidationResult, float, List[ValidationAttempt]]:
        """Run validation synchronously. Returns (result, confidence, attempts)."""
        types = validation_types or [ValidationType.VULNERABILITY]
        context = context or {}
        attempts = []

        # find validators for each type
        with self._lock:
            validators = [v for v in self._validators.values() if v.enabled]

        type_validators = {}
        for vt in types:
            type_validators[vt] = [v for v in validators if v.validation_type == vt]

        all_results = []
        overall_passed = True

        for vt in types:
            vs = type_validators.get(vt, [])
            if not vs:
                # no validators for this type, skip
                continue

            for validator in vs:
                attempt = ValidationAttempt(
                    validator_name=validator.name,
                    validation_type=vt,
                    target_id=str(getattr(target, "finding_id", getattr(target, "candidate_id", ""))),
                    confidence_before=confidence_before,
                )
                attempt.started_at = time.monotonic()

                try:
                    result, boost, evidence_list = validator.validate(target, context)
                    attempt.result = result
                    attempt.confidence_after = confidence_before + boost
                    attempt.confidence_delta = boost
                    attempt.evidence = evidence_list
                    if result in (ValidationResult.FAILED,):
                        overall_passed = False
                except Exception as exc:  # noqa: BLE001
                    attempt.result = ValidationResult.ERROR
                    attempt.errors.append(str(exc))
                    overall_passed = False
                    logger.error("validator %s failed: %s", validator.name, exc)

                attempt.completed_at = time.monotonic()
                attempts.append(attempt)
                all_results.append((attempt.result, attempt.confidence_delta, attempt.evidence))

                # store in history
                self._store_attempt(attempt)

        # calculate final confidence
        final_confidence = self._confidence_engine.calculate(
            confidence_before, all_results, source_count
        )

        # determine overall result
        if not all_results:
            overall_result = ValidationResult.SKIPPED
        elif overall_passed and any(r[0] == ValidationResult.PASSED for r in all_results):
            overall_result = ValidationResult.PASSED
        elif any(r[0] == ValidationResult.PASSED for r in all_results):
            overall_result = ValidationResult.PARTIAL
        else:
            overall_result = ValidationResult.FAILED

        logger.info("validation completed: result=%s, confidence=%.3f->%.3f",
                    overall_result.value, confidence_before, final_confidence)

        return overall_result, final_confidence, attempts

    def process_job(self, job: ValidationJob) -> ValidationJob:
        """Process a validation job from the queue."""
        job.status = ValidationStatus.RUNNING
        job.started_at = time.monotonic()

        try:
            result, confidence, attempts = self.validate(
                job.target,
                validation_types=job.validation_types,
                context=job.context,
                confidence_before=job.confidence_before,
            )
            job.result = result
            job.confidence_after = confidence
            job.attempts = attempts
            job.status = ValidationStatus.COMPLETED
        except Exception as exc:  # noqa: BLE001
            job.status = ValidationStatus.FAILED
            logger.error("validation job %s failed: %s", job.job_id, exc)

        job.completed_at = time.monotonic()

        # notify listeners
        for cb in self._listeners:
            try:
                cb(job)
            except Exception as exc:  # noqa: BLE001
                logger.error("validation listener failed: %s", exc)

        return job

    def process_queue(self, max_jobs: int = 10) -> int:
        """Process up to max_jobs from the queue. Returns count processed."""
        processed = 0
        for _ in range(max_jobs):
            job = self._queue.dequeue()
            if job is None:
                break
            self.process_job(job)
            processed += 1
        return processed

    def on_job_complete(self, callback: Callable[[ValidationJob], None]) -> None:
        self._listeners.append(callback)

    # -- history --

    def _store_attempt(self, attempt: ValidationAttempt) -> None:
        with self._lock:
            self._history.append(attempt)
            if len(self._history) > self._max_history:
                self._history = self._history[-self._max_history // 2:]

    def get_history(self, target_id: Optional[str] = None,
                    validator_name: Optional[str] = None,
                    limit: int = 100) -> List[ValidationAttempt]:
        with self._lock:
            results = list(self._history)
        if target_id:
            results = [a for a in results if a.target_id == target_id]
        if validator_name:
            results = [a for a in results if a.validator_name == validator_name]
        return results[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._history)
            passed = sum(1 for a in self._history if a.result == ValidationResult.PASSED)
            failed = sum(1 for a in self._history if a.result == ValidationResult.FAILED)
            partial = sum(1 for a in self._history if a.result == ValidationResult.PARTIAL)
            errors = sum(1 for a in self._history if a.result == ValidationResult.ERROR)

            # by validator
            by_validator = {}
            for a in self._history:
                by_validator.setdefault(a.validator_name, {"passed": 0, "failed": 0, "partial": 0, "error": 0})
                by_validator[a.validator_name][a.result.value] = by_validator[a.validator_name].get(a.result.value, 0) + 1

            # average confidence delta
            deltas = [a.confidence_delta for a in self._history]
            avg_delta = sum(deltas) / len(deltas) if deltas else 0.0

            return {
                "total_attempts": total,
                "passed": passed,
                "failed": failed,
                "partial": partial,
                "errors": errors,
                "pass_rate": round(passed / total * 100, 1) if total > 0 else 0.0,
                "by_validator": by_validator,
                "average_confidence_delta": round(avg_delta, 3),
                "queue_size": self._queue.size(),
                "queue_total": self._queue.total(),
            }

    # -- reproduction tracking --

    def get_reproduction_report(self, target_id: str) -> Dict[str, Any]:
        """Get a full reproduction/validation report for a target."""
        attempts = self.get_history(target_id=target_id)
        if not attempts:
            return {"target_id": target_id, "attempts": [], "summary": "No validation attempts"}

        passed = sum(1 for a in attempts if a.result == ValidationResult.PASSED)
        failed = sum(1 for a in attempts if a.result == ValidationResult.FAILED)

        all_evidence = []
        for a in attempts:
            all_evidence.extend(a.evidence)

        return {
            "target_id": target_id,
            "total_attempts": len(attempts),
            "passed": passed,
            "failed": failed,
            "validators_used": list(set(a.validator_name for a in attempts)),
            "evidence_count": len(all_evidence),
            "evidence": [e.to_dict() for e in all_evidence],
            "attempts": [a.to_dict() for a in attempts],
            "first_validated": min(a.started_at for a in attempts),
            "last_validated": max(a.completed_at or a.started_at for a in attempts),
            "summary": f"{passed}/{len(attempts)} validations passed",
        }

    # -- false positive detection --

    def detect_false_positives(self, target: Any, context: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        """Quick check if a detection is likely a false positive."""
        ctx = context or {}
        reasons = []

        # Weak evidence check
        evidence_count = ctx.get("evidence_count", 0)
        if evidence_count == 0:
            reasons.append("no evidence provided")

        # Single weak source
        source_count = ctx.get("source_count", 1)
        if source_count == 1 and ctx.get("source_reliability", 1.0) < 0.5:
            reasons.append("single unreliable source")

        # Scope mismatch
        if not ctx.get("in_scope", True):
            reasons.append("target not in scope")

        # Version-only detection
        if ctx.get("version_only", False) and not ctx.get("component_present", False):
            reasons.append("version-only detection without component confirmation")

        # Header-only detection
        if ctx.get("header_only", False) and evidence_count < 2:
            reasons.append("header-only detection with insufficient evidence")

        is_fp = len(reasons) >= 2
        reason_str = "; ".join(reasons) if reasons else "no false positive indicators"
        return is_fp, reason_str

    # -- validation report --

    def generate_report(self) -> Dict[str, Any]:
        """Generate a validation system report."""
        stats = self.get_stats()
        validators = self.list_validators()
        return {
            "timestamp": time.monotonic(),
            "stats": stats,
            "validators": validators,
            "queue": {
                "size": self._queue.size(),
                "total": self._queue.total(),
            },
        }

    # -- queue access --

    @property
    def queue(self) -> ValidationQueue:
        return self._queue

    @property
    def confidence_engine(self) -> ConfidenceEngine:
        return self._confidence_engine


# ---------------------------------------------------------------------------
# Validation worker (simulated)
# ---------------------------------------------------------------------------

class ValidationWorker:
    """A worker that processes validation jobs from the queue."""

    def __init__(self, worker_id: str, engine: ValidationEngineLayer):
        self.worker_id = worker_id
        self.engine = engine
        self._running = False
        self._processed = 0
        self._errors = 0

    def process_one(self) -> bool:
        """Process one job from the queue. Returns True if a job was processed."""
        job = self.engine.queue.dequeue()
        if job is None:
            return False
        try:
            self.engine.process_job(job)
            self._processed += 1
            return True
        except Exception as exc:  # noqa: BLE001
            self._errors += 1
            logger.error("worker %s error: %s", self.worker_id, exc)
            return False

    def process_all(self, max_jobs: int = 100) -> int:
        """Process up to max_jobs. Returns count processed."""
        count = 0
        for _ in range(max_jobs):
            if not self.process_one():
                break
            count += 1
        return count

    def get_stats(self) -> Dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "processed": self._processed,
            "errors": self._errors,
            "running": self._running,
        }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_validation_engine_layer() -> ValidationEngineLayer:
    return ValidationEngineLayer()


def create_validation_worker(worker_id: str, engine: ValidationEngineLayer) -> ValidationWorker:
    return ValidationWorker(worker_id=worker_id, engine=engine)


def create_confidence_engine() -> ConfidenceEngine:
    return ConfidenceEngine()


__all__ = [
    "ValidationType", "ValidationResult", "ValidationPriority", "ValidationStatus",
    "ValidationRule", "ValidationEvidence", "ValidationAttempt", "Validator",
    "AssetValidator", "ServiceValidator", "TechnologyValidator",
    "VulnerabilityValidator", "EvidenceValidator",
    "ConfidenceEngine", "ValidationJob", "ValidationQueue",
    "ValidationEngineLayer", "ValidationWorker",
    "create_validation_engine_layer", "create_validation_worker", "create_confidence_engine",
]
