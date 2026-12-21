"""Validation framework — evidence, confidence scoring, deduplication.

Detection does not automatically become a confirmed vulnerability. This
framework applies validation rules, evidence requirements, confidence
scoring, and cross-engine agreement before a finding is promoted.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .result_model import (
    ConfidenceLevel,
    Severity,
    UnifiedSecurityResult,
    ValidationStatus,
)


@dataclass
class ValidationRule:
    """A rule governing how a finding class is validated."""

    rule_id: str
    name: str
    description: str
    engine_types: set[str] = field(default_factory=set)
    required_evidence_types: set[str] = field(default_factory=set)
    min_confidence: ConfidenceLevel = ConfidenceLevel.LOW
    min_engines_agree: int = 1
    auto_validate: bool = False


@dataclass
class ValidationDecision:
    """Outcome of validating a result."""

    result_id: str
    validated: bool
    status: ValidationStatus
    confidence: ConfidenceLevel
    score: float
    reasons: list[str] = field(default_factory=list)
    required_evidence_missing: list[str] = field(default_factory=list)


class ValidationFramework:
    """Applies validation rules to engine results."""

    def __init__(self) -> None:
        self._rules: dict[str, ValidationRule] = {}
        self._default_rule = ValidationRule(
            rule_id="default",
            name="default validation",
            description="Default: unvalidated until explicitly confirmed",
            auto_validate=False,
        )

    def add_rule(self, rule: ValidationRule) -> None:
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> ValidationRule | None:
        return self._rules.get(rule_id)

    def validate(self, result: UnifiedSecurityResult,
                 rule_id: str | None = None) -> ValidationDecision:
        """Validate a result against a rule (or the default rule)."""
        rule = self._rules.get(rule_id) if rule_id else None
        if rule is None:
            rule = self._default_rule

        reasons: list[str] = []
        missing_evidence: list[str] = []

        # Engine type filter
        if rule.engine_types and result.engine_type not in rule.engine_types:
            reasons.append(
                f"engine type '{result.engine_type}' not covered by rule"
            )

        # Evidence type requirements
        present = {e.evidence_type.value for e in result.evidence}
        for required in rule.required_evidence_types:
            if required not in present:
                missing_evidence.append(required)

        # Confidence floor
        conf_order = {
            ConfidenceLevel.LOW: 0, ConfidenceLevel.MEDIUM: 1,
            ConfidenceLevel.HIGH: 2, ConfidenceLevel.CONFIRMED: 3,
        }
        meets_confidence = conf_order.get(result.confidence, 0) >= \
            conf_order.get(rule.min_confidence, 0)
        if not meets_confidence:
            reasons.append(
                f"confidence {result.confidence.value} below minimum "
                f"{rule.min_confidence.value}"
            )

        validated = (
            not missing_evidence
            and meets_confidence
            and (rule.auto_validate or result.validation_status
                 == ValidationStatus.VALIDATED)
        )

        status = (ValidationStatus.VALIDATED if validated
                  else ValidationStatus.VALIDATION_PENDING)
        score = self._compute_score(result, rule, validated)

        return ValidationDecision(
            result_id=result.result_id,
            validated=validated,
            status=status,
            confidence=result.confidence,
            score=score,
            reasons=reasons,
            required_evidence_missing=missing_evidence,
        )

    def apply_to_all(self,
                     results: list[UnifiedSecurityResult],
                     rule_id: str | None = None
                     ) -> list[ValidationDecision]:
        return [self.validate(r, rule_id) for r in results]

    @staticmethod
    def _compute_score(result: UnifiedSecurityResult, rule: ValidationRule,
                       validated: bool) -> float:
        weight = {
            Severity.INFO: 0.1, Severity.LOW: 0.3, Severity.MEDIUM: 0.5,
            Severity.HIGH: 0.8, Severity.CRITICAL: 1.0,
        }.get(result.severity, 0.1)
        conf = result.confidence_score or 0.25
        score = weight * conf * 100
        if validated:
            score = min(100.0, score * 1.2)
        if result.is_false_positive:
            score = 0.0
        return round(score, 2)
