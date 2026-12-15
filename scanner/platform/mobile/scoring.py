"""Per-app aggregate risk scoring for mobile findings."""

from __future__ import annotations

from dataclasses import dataclass

from .models import MobileApp

_SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 7, "low": 2}


@dataclass
class RiskScore:
    score: int
    band: str
    factors: list[str]

    def to_dict(self) -> dict:
        return {"score": self.score, "band": self.band, "factors": list(self.factors)}


def _band(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def score_app(app: MobileApp, observations) -> RiskScore:
    factors: list[str] = []
    score = 0
    for obs in observations:
        weight = _SEVERITY_WEIGHTS.get(str(obs.severity).lower(), 1)
        # repeated low findings saturate rather than stack linearly
        if obs.severity == "low":
            weight = 1
        score += weight
        if len(factors) < 12:
            factors.append(f"{obs.vuln_class} ({obs.severity})")
    if app.debuggable:
        score += 10
        factors.append("debuggable build")
    exported_providers = sum(1 for c in app.components if c.kind == "provider" and c.exported)
    if exported_providers:
        score += min(15, exported_providers * 5)
        factors.append(f"{exported_providers} exported provider(s)")
    high_secrets = sum(1 for s in app.secrets if s.confidence >= 85)
    if high_secrets:
        score += min(15, high_secrets * 5)
        factors.append(f"{high_secrets} high-confidence secret(s)")
    score = max(0, min(100, score))
    return RiskScore(score=score, band=_band(score), factors=factors)
