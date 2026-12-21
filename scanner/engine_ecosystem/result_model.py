"""Unified result model — normalization layer for all engine output.

Every engine result is converted into :class:`UnifiedSecurityResult`, giving
Enumerator a single canonical object regardless of which engine produced it.
This supports deduplication, correlation, confidence scoring, and reporting
across heterogeneous engines.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


class EvidenceType(Enum):
    HTTP_RESPONSE = "http_response"
    SCREENSHOT = "screenshot"
    BANNER = "banner"
    CERTIFICATE = "certificate"
    DNS_RECORD = "dns_record"
    SCRIPT_CONTENT = "script_content"
    SOURCE_CODE = "source_code"
    NETWORK_FLOW = "network_flow"
    LOG_ENTRY = "log_entry"
    OTHER = "other"


class ConfidenceLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class ValidationStatus(Enum):
    UNVALIDATED = "unvalidated"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    VALIDATION_PENDING = "validation_pending"
    VALIDATION_FAILED = "validation_failed"


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Evidence:
    """A piece of supporting evidence for a result."""

    evidence_id: str
    evidence_type: EvidenceType
    description: str
    content: Any = None
    source_engine: str | None = None
    source_endpoint: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Asset:
    """A discovered or targeted asset."""

    asset_id: str
    asset_type: str  # domain | ip | url | host | service | certificate
    value: str
    scope: bool = True
    first_seen: datetime = field(default_factory=lambda: datetime.now(UTC))
    last_seen: datetime = field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Endpoint:
    """A network endpoint."""

    endpoint_id: str
    url: str
    method: str = "GET"
    host: str | None = None
    port: int | None = None
    path: str | None = None
    scheme: str | None = None
    asset_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Technology:
    """A detected technology fingerprint."""

    name: str
    version: str | None = None
    category: str | None = None
    confidence: float = 0.0
    evidence: list[str] = field(default_factory=list)


@dataclass
class UnifiedSecurityResult:
    """A single normalized finding/result from any engine."""

    result_id: str
    engine_id: str
    engine_name: str
    engine_type: str

    # What was found
    title: str
    description: str

    # Where / what it applies to
    asset: Asset | None = None
    endpoint: Endpoint | None = None
    technology: Technology | None = None

    # Classification
    severity: Severity = Severity.INFO
    confidence: ConfidenceLevel = ConfidenceLevel.LOW
    confidence_score: float = 0.0
    evidence: list[Evidence] = field(default_factory=list)

    # Timestamps
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    # Lifecycle
    validation_status: ValidationStatus = ValidationStatus.UNVALIDATED
    is_duplicate: bool = False
    duplicate_of: str | None = None
    is_false_positive: bool = False
    is_suppressed: bool = False

    # Reasoning / correlation
    risk_score: float = 0.0
    related_results: list[str] = field(default_factory=list)
    attack_chain_step: int | None = None
    reasoning: str | None = None
    remediation: str | None = None

    # Raw engine output preserved for debugging / re-processing
    raw_output: dict[str, Any] = field(default_factory=dict)

    def mark_validated(self, confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
                       score: float = 0.0) -> None:
        self.validation_status = ValidationStatus.VALIDATED
        self.confidence = confidence
        self.confidence_score = score
        self.updated_at = datetime.now(UTC)

    def mark_false_positive(self) -> None:
        self.validation_status = ValidationStatus.FALSE_POSITIVE
        self.is_false_positive = True
        self.updated_at = datetime.now(UTC)

    def add_evidence(self, evidence: Evidence) -> None:
        self.evidence.append(evidence)
        self.updated_at = datetime.now(UTC)

    def to_dict(self) -> dict[str, Any]:
        return {
            "result_id": self.result_id,
            "engine_id": self.engine_id,
            "engine_name": self.engine_name,
            "engine_type": self.engine_type,
            "title": self.title,
            "description": self.description,
            "asset": self.asset.__dict__ if self.asset else None,
            "endpoint": self.endpoint.__dict__ if self.endpoint else None,
            "technology": self.technology.__dict__ if self.technology else None,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "confidence_score": self.confidence_score,
            "evidence": [e.__dict__ for e in self.evidence],
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "validation_status": self.validation_status.value,
            "is_duplicate": self.is_duplicate,
            "duplicate_of": self.duplicate_of,
            "is_false_positive": self.is_false_positive,
            "is_suppressed": self.is_suppressed,
            "risk_score": self.risk_score,
            "related_results": self.related_results,
            "attack_chain_step": self.attack_chain_step,
            "reasoning": self.reasoning,
            "remediation": self.remediation,
            "raw_output": self.raw_output,
        }
