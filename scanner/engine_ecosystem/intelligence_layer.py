"""Intelligence layer — correlation, risk scoring, attack-path reasoning.

Enumerator acts as the brain: it combines results from all engines, removes
duplicates, boosts confidence on multi-engine agreement, detects attack
chains, and prioritizes risks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from .result_model import (
    ConfidenceLevel,
    Severity,
    UnifiedSecurityResult,
    ValidationStatus,
)


@dataclass
class CorrelationCluster:
    """A group of related results from potentially different engines."""

    cluster_id: str
    title: str
    description: str
    result_ids: list[str] = field(default_factory=list)
    engines: list[str] = field(default_factory=list)
    combined_confidence: ConfidenceLevel = ConfidenceLevel.LOW
    combined_severity: Severity = Severity.INFO
    risk_score: float = 0.0
    reasoning: str | None = None
    attack_chain_step: int | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass
class AttackChainStep:
    """One step in an inferred attack chain."""

    step: int
    title: str
    description: str
    result_ids: list[str] = field(default_factory=list)
    confidence: ConfidenceLevel = ConfidenceLevel.LOW


@dataclass
class IntelligenceReport:
    """Correlated intelligence output for an assessment."""

    clusters: list[CorrelationCluster] = field(default_factory=list)
    attack_chains: list[list[AttackChainStep]] = field(default_factory=list)
    top_risks: list[CorrelationCluster] = field(default_factory=list)
    summary: str = ""
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


class IntelligenceLayer:
    """Core reasoning/correlation engine for Enumerator."""

    def __init__(self) -> None:
        self._results: dict[str, UnifiedSecurityResult] = {}

    def register_result(self, result: UnifiedSecurityResult) -> None:
        self._results[result.result_id] = result

    def register_results(self, results: list[UnifiedSecurityResult]) -> None:
        for r in results:
            self.register_result(r)

    def deduplicate(self,
                    results: list[UnifiedSecurityResult] | None = None
                    ) -> list[UnifiedSecurityResult]:
        """Mark duplicates when multiple engines report the same finding."""
        targets = results if results is not None else list(self._results.values())
        seen: dict[str, UnifiedSecurityResult] = {}
        duplicates: list[UnifiedSecurityResult] = []
        for result in targets:
            key = self._dedup_key(result)
            if key in seen:
                result.is_duplicate = True
                result.duplicate_of = seen[key].result_id
                duplicates.append(result)
            else:
                seen[key] = result
        return duplicates

    def correlate(self,
                  results: list[UnifiedSecurityResult] | None = None
                  ) -> IntelligenceReport:
        """Correlate results into clusters, boost confidence, infer chains."""
        targets = results if results is not None else list(self._results.values())
        non_dupes = [r for r in targets if not r.is_duplicate]

        clusters: list[CorrelationCluster] = []
        grouped: dict[str, list[UnifiedSecurityResult]] = {}
        for r in non_dupes:
            grouped.setdefault(r.engine_type or "unknown", []).append(r)

        for cluster_idx, (engine_type, group) in enumerate(grouped.items(), start=1):
            combined_severity = self._max_severity([r.severity for r in group])
            combined_confidence = self._boost_confidence(
                [r.confidence for r in group], len(group)
            )
            risk_score = sum(self._severity_weight(r.severity)
                             * (r.confidence_score or 0.0) for r in group)
            cluster = CorrelationCluster(
                cluster_id=f"cluster-{cluster_idx}",
                title=f"{engine_type} correlated findings",
                description=(
                    f"{len(group)} finding(s) from {engine_type} engine(s)"
                ),
                result_ids=[r.result_id for r in group],
                engines=list({r.engine_id for r in group}),
                combined_confidence=combined_confidence,
                combined_severity=combined_severity,
                risk_score=risk_score,
                reasoning=(
                    "Multiple engines agree" if len(group) > 1 else
                    "Single engine finding"
                ),
            )
            clusters.append(cluster)

        clusters.sort(key=lambda c: c.risk_score, reverse=True)
        top_risks = clusters[:10]

        report = IntelligenceReport(
            clusters=clusters,
            attack_chains=self._infer_chains(non_dupes),
            top_risks=top_risks,
            summary=(
                f"{len(non_dupes)} unique findings across "
                f"{len(clusters)} clusters; {len(top_risks)} high-risk areas."
            ),
        )
        return report

    def score_risk(self, result: UnifiedSecurityResult) -> float:
        """Compute a 0-100 risk score for a single result."""
        weight = self._severity_weight(result.severity)
        conf = result.confidence_score or {
            ConfidenceLevel.LOW: 0.25,
            ConfidenceLevel.MEDIUM: 0.5,
            ConfidenceLevel.HIGH: 0.75,
            ConfidenceLevel.CONFIRMED: 1.0,
        }.get(result.confidence, 0.25)
        base = weight * conf * 20
        if result.validation_status == ValidationStatus.VALIDATED:
            base *= 1.25
        if result.is_false_positive:
            base = 0.0
        return min(100.0, base)

    def top_risks(self,
                  results: list[UnifiedSecurityResult] | None = None,
                  limit: int = 10) -> list[UnifiedSecurityResult]:
        targets = results if results is not None else list(self._results.values())
        scored = [(r, self.score_risk(r)) for r in targets if not r.is_false_positive]
        scored.sort(key=lambda x: x[1], reverse=True)
        return [r for r, _ in scored[:limit]]

    # -- internal helpers ---------------------------------------------
    @staticmethod
    def _dedup_key(result: UnifiedSecurityResult) -> str:
        parts = [
            result.engine_type or "",
            result.title.lower().strip(),
            result.endpoint.url if result.endpoint else "",
            result.asset.value if result.asset else "",
        ]
        return "|".join(parts)

    @staticmethod
    def _max_severity(severities: list[Severity]) -> Severity:
        order = {
            Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2,
            Severity.HIGH: 3, Severity.CRITICAL: 4,
        }
        return max(severities, key=lambda s: order.get(s, 0)) if severities \
            else Severity.INFO

    @staticmethod
    def _severity_weight(severity: Severity) -> float:
        return {
            Severity.INFO: 0.1, Severity.LOW: 0.3, Severity.MEDIUM: 0.5,
            Severity.HIGH: 0.8, Severity.CRITICAL: 1.0,
        }.get(severity, 0.1)

    @staticmethod
    def _boost_confidence(confidences: list[ConfidenceLevel], count: int
                          ) -> ConfidenceLevel:
        order = {
            ConfidenceLevel.LOW: 0, ConfidenceLevel.MEDIUM: 1,
            ConfidenceLevel.HIGH: 2, ConfidenceLevel.CONFIRMED: 3,
        }
        best = max(confidences, key=lambda c: order.get(c, 0)) \
            if confidences else ConfidenceLevel.LOW
        if count >= 3 and best != ConfidenceLevel.CONFIRMED:
            return ConfidenceLevel.HIGH
        if count >= 2 and best == ConfidenceLevel.LOW:
            return ConfidenceLevel.MEDIUM
        return best

    def _infer_chains(self,
                      results: list[UnifiedSecurityResult]
                      ) -> list[list[AttackChainStep]]:
        """Heuristic attack-chain inference (placeholder for deeper reasoning)."""
        chains: list[list[AttackChainStep]] = []
        high = [r for r in results if r.severity in (Severity.HIGH, Severity.CRITICAL)]
        if not high:
            return chains
        steps = [
            AttackChainStep(
                step=i + 1,
                title=r.title,
                description=r.description,
                result_ids=[r.result_id],
                confidence=r.confidence,
            )
            for i, r in enumerate(high[:5])
        ]
        chains.append(steps)
        return chains
