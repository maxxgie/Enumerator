"""Explainable network exposure scoring."""

from __future__ import annotations

from ..network.protocols import SENSITIVE_SERVICES

SEVERITY_BY_SCORE = [
    (80, "critical"), (60, "high"), (40, "medium"),
    (20, "low"), (0, "informational"),
]


class NetworkRiskEngine:
    def evaluate(self, fact: dict) -> dict:
        service = (fact.get("service") or "").lower()
        score = 0
        reasons = []
        if service in SENSITIVE_SERVICES:
            score += 45
            reasons.append("sensitive service")
        if fact.get("category") == "database":
            score += 25
            reasons.append("database service")
        if fact.get("category") in ("remote-access", "file-sharing"):
            score += 15
            reasons.append("remote/file access")
        if not (fact.get("tls") or {}):
            score += 15
            reasons.append("plaintext service")
        if fact.get("version"):
            score += 10
            reasons.append("service version disclosed")
        score = min(100, score)
        severity = next(name for threshold, name in SEVERITY_BY_SCORE
                        if score >= threshold)
        return {"score": score, "severity": severity, "reasons": reasons}