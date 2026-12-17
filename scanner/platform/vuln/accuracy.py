"""Accuracy and false-positive reduction.

Builds per-root baselines (wildcard A/AAAA, NXDOMAIN, content) and scores
verification results against them, then runs a second-pass re-verification for
medium-confidence hits.
"""

from __future__ import annotations

import random
import string
from dataclasses import dataclass, field
from typing import cast


def _rand_label(k: int = 16) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=k))


@dataclass
class Baseline:
    wildcard_a: list[str] = field(default_factory=list)
    wildcard_aaaa: list[str] = field(default_factory=list)
    wildcard_content_hash: str | None = None
    nxdomain: bool = False
    resolver: object | None = None

    @classmethod
    async def build(cls, root: str, resolver, probes: int = 3) -> Baseline:
        b = cls(resolver=resolver)
        a: set[str] = set()
        aaaa: set[str] = set()
        for _ in range(probes):
            host = f"{_rand_label()}.{root}"
            rec = await resolver.resolve_record(host)
            a.update(rec.get("a_records", []))
            aaaa.update(rec.get("aaaa_records", []))
        b.wildcard_a = sorted(a)
        b.wildcard_aaaa = sorted(aaaa)
        b.nxdomain = not a and not aaaa
        return b

    def is_wildcard(self, result: dict) -> bool:
        if self.wildcard_a or self.wildcard_aaaa:
            rec_a = set(result.get("a_records", []))
            rec_aaaa = set(result.get("aaaa_records", []))
            if rec_a and rec_a <= set(self.wildcard_a):
                return True
            if rec_aaaa and rec_aaaa <= set(self.wildcard_aaaa):
                return True
        if self.wildcard_content_hash and result.get("content_hash"):
            return result["content_hash"] == self.wildcard_content_hash
        return False


DEFAULT_WEIGHTS = {
    "vulnerable": 8.0,
    "needs_manual_verification": 5.0,
    "no_fingerprint_match": 0.0,
    "high": 1.0,
    "medium": 0.7,
    "low": 0.4,
    "tls_valid": 1.5,
    "wildcard": -2.0,
    "criticality": 0.5,
    "validated": 2.0,
}


class AccuracyScorer:
    """Adjust status/confidence using a baseline and multi-signal evidence."""

    def __init__(self, baseline: Baseline | None = None,
                 weights: dict | None = None):
        self.baseline = baseline
        self.weights = {**DEFAULT_WEIGHTS, **(weights or {})}

    def score(self, result: dict) -> dict:
        status = result.get("status", "no_fingerprint_match")
        confidence = result.get("confidence") or "low"
        reasons: list[str] = []

        if self.baseline is not None:
            if self.baseline.is_wildcard(result):
                status = "needs_manual_verification"
                reasons.append("matches_wildcard_baseline")
            if self.baseline.nxdomain and not result.get("http_status"):
                status = "no_fingerprint_match"
                reasons.append("nxdomain_baseline")

        signals = result.get("fp_signals") or {}
        if status == "vulnerable" and any(signals.values()):
            status = "needs_manual_verification"
            reasons.append("fp_signal_present")

        if status == "vulnerable" and confidence == "low":
            status = "needs_manual_verification"
            reasons.append("low_confidence")

        if status == "needs_manual_verification" and not reasons:
            reasons.append("manual_threshold")

        return {"status": status, "confidence": confidence,
                "reasons": reasons,
                "risk_score": self._risk(status, confidence, result)}

    def _risk(self, status: str, confidence: str,
              result: dict | None = None) -> float:
        w = self.weights
        score = w.get(status, 0.0) * w.get(confidence, 0.5)
        r = result or {}
        tls = r.get("tls") or {}
        if isinstance(tls, dict) and tls.get("valid"):
            score += w.get("tls_valid", 0.0)
        if self.baseline is not None and self.baseline.is_wildcard(r):
            score += w.get("wildcard", 0.0)
        crit = r.get("criticality")
        if isinstance(crit, (int, float)) and not isinstance(crit, bool):
            score += w.get("criticality", 0.0) * crit
        if r.get("validated"):
            score += w.get("validated", 0.0)
        return round(max(0.0, score), 2)


async def second_pass(results: list[dict], verifier,
                      threshold: str = "needs_manual_verification") -> list[dict]:
    """Re-verify medium/manual results once to confirm reproducibility."""
    order = {"no_fingerprint_match": 0, "needs_manual_verification": 1,
             "vulnerable": 2}
    retry = [r for r in results
             if order.get(cast(str, r.get("status") or ""), 0)
             >= order.get(cast(str, threshold), 1)]
    if not retry:
        return results
    confirmed = await verifier.run(retry)
    by_host = {r["subdomain"]: r for r in confirmed}
    out = []
    for r in results:
        out.append(by_host.get(r["subdomain"], r))
    return out