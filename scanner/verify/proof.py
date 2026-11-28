"""Proof engine — turn fingerprint matches into evidence-backed conclusions.

Combines DNS, HTTP, TLS, content-stability and false-positive signals into a
``proof_level`` (confirmed / probable / manual / none) with a numeric score and
explicit reasons. This is the layer that answers "is this a real takeover?"
instead of "does a fingerprint string appear?".
"""

from __future__ import annotations

from dataclasses import dataclass, field

WEIGHTS = {
    "fingerprint": 30,
    "vulnerable_status": 25,
    "high_confidence": 15,
    "stable": 15,
    "no_fp_signal": 10,
    "http_ok": 5,
}


@dataclass
class Proof:
    subdomain: str
    level: str
    score: float
    reasons: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)

    @property
    def confirmed(self) -> bool:
        return self.level == "confirmed"


def _has_fp_signal(result: dict) -> bool:
    return any((result.get("fp_signals") or {}).values())


class ProofEngine:
    def __init__(self, weights: dict | None = None):
        self.weights = {**WEIGHTS, **(weights or {})}

    def evaluate(self, result: dict, validation: dict | None = None) -> Proof:
        validation = validation or {}
        status = result.get("status", "no_fingerprint_match")
        confidence = result.get("confidence")
        reasons: list[str] = []
        score = 0.0

        matched = bool(result.get("matched_service"))
        if matched:
            score += self.weights["fingerprint"]
            reasons.append("fingerprint_matched")
        else:
            reasons.append("no_fingerprint")

        if status == "vulnerable":
            score += self.weights["vulnerable_status"]
            reasons.append("vulnerable_status")

        if confidence == "high":
            score += self.weights["high_confidence"]
            reasons.append("high_confidence")

        if validation.get("stable"):
            score += self.weights["stable"]
            reasons.append("stable_recheck")
        elif validation:
            reasons.append("unstable_recheck")

        if matched and not _has_fp_signal(result):
            score += self.weights["no_fp_signal"]
            reasons.append("no_fp_signal")
        elif _has_fp_signal(result):
            reasons.append("fp_signal_present")

        http_status = result.get("http_status")
        if http_status:
            score += self.weights["http_ok"]
            reasons.append(f"http_{http_status}")

        if result.get("wildcard"):
            reasons.append("wildcard_baseline")

        level = self._level(status, matched, validation, result)
        return Proof(subdomain=result.get("subdomain", ""), level=level,
                     score=round(min(score, 100.0), 1), reasons=reasons,
                     evidence={
                         "status": status, "confidence": confidence,
                         "matched_service": result.get("matched_service"),
                         "http_status": http_status,
                         "content_hash": result.get("content_hash"),
                         "validation": validation,
                     })

    @staticmethod
    def _level(status: str, matched: bool, validation: dict,
               result: dict) -> str:
        if result.get("claim_confirmed"):
            return "confirmed"
        if status == "vulnerable" and matched and validation.get("stable") \
                and not _has_fp_signal(result) and not result.get("wildcard"):
            return "confirmed"
        if status == "vulnerable" and matched:
            return "probable"
        if status in ("vulnerable", "needs_manual_verification"):
            return "manual"
        return "none"