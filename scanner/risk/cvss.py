"""CVSS 3.1 / 4.0 base scoring and CWE severity mapping (spec 13 §6).

The CVSS 3.1 base score is computed with the official formula and roundup
rule. The 4.0 base score is a deterministic approximation over the 4.0 base
metrics (the full macro-based 4.0 model is out of scope); it is documented as
an approximation and always paired with a derived severity so callers have an
explainable result. CWE identifiers map to a default severity hint when no
vector is supplied.
"""

from __future__ import annotations

import math
import re

SEVERITY_ORDER = ["none", "low", "medium", "high", "critical"]

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}


def _roundup(value: float) -> float:
    """CVSS 3.1 roundup: smallest one-decimal value >= input."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_from_score(score: float) -> str:
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def _metrics(vector: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (vector or "").split("/"):
        if ":" in part:
            key, value = part.split(":", 1)
            out[key.strip().upper()] = value.strip().upper()
    return out


def cvss31_base(vector: str) -> dict:
    """Compute the CVSS 3.1 base score from a vector string."""
    m = _metrics(vector)
    av = _AV.get(m.get("AV", "N"), 0.85)
    ac = _AC.get(m.get("AC", "L"), 0.77)
    scope_changed = m.get("S", "U") == "C"
    pr = (_PR_C if scope_changed else _PR_U).get(m.get("PR", "N"), 0.85)
    ui = _UI.get(m.get("UI", "N"), 0.85)
    cia = {"C": {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("C", "N"), 0.0),
           "I": {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("I", "N"), 0.0),
           "A": {"H": 0.56, "L": 0.22, "N": 0.0}.get(m.get("A", "N"), 0.0)}
    iss = 1.0 - (1.0 - cia["C"]) * (1.0 - cia["I"]) * (1.0 - cia["A"])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = _roundup(min(impact + exploitability, 10.0))
    return {"version": "3.1", "score": round(score, 1),
            "severity": severity_from_score(score),
            "vector": vector, "scope_changed": scope_changed}


# Simplified CVSS 4.0 base approximation over the base metrics.
def cvss40_base(vector: str) -> dict:
    """Deterministic approximation of the CVSS 4.0 base score.

    The full 4.0 macro model is out of scope; this maps the 4.0 base metrics
    (AV/AC/PR/UI/VC/VI/VA/SC/SI/SA) to a 0-10 score with the same severity
    bands. It is intentionally conservative and explainable.
    """
    m = _metrics(vector)
    av = {"N": 0.9, "A": 0.7, "L": 0.6, "P": 0.3}.get(m.get("AV", "N"), 0.9)
    ac = {"L": 0.8, "H": 0.5}.get(m.get("AC", "L"), 0.8)
    pr = {"N": 0.9, "L": 0.7, "H": 0.4}.get(m.get("PR", "N"), 0.9)
    ui = {"N": 0.9, "P": 0.6, "A": 0.5}.get(m.get("UI", "N"), 0.9)
    base = {"H": 0.6, "L": 0.3, "N": 0.0}
    v = sum(base.get(m.get(k, "N"), 0.0) for k in ("VC", "VI", "VA"))
    s = sum(base.get(m.get(k, "N"), 0.0) for k in ("SC", "SI", "SA"))
    impact = 0.6 * v + 0.4 * s
    exploitability = 0.35 * av * ac * pr * ui
    score = _roundup(min(10.0, (impact + exploitability) * 10.0 / 1.35))
    score = max(0.0, min(10.0, score))
    return {"version": "4.0", "score": round(score, 1),
            "severity": severity_from_score(score),
            "vector": vector, "approximate": True}


def score_vector(vector: str) -> dict:
    """Score a CVSS 3.1 or 4.0 vector, dispatching on the vector prefix."""
    vector = (vector or "").strip()
    if vector.startswith("CVSS:4"):
        return cvss40_base(vector)
    return cvss31_base(vector)


# Default CWE severity hints when no vector is available.
CWE_SEVERITY: dict[str, str] = {
    "CWE-79": "high", "CWE-89": "critical", "CWE-94": "high",
    "CWE-98": "high", "CWE-78": "critical", "CWE-77": "high",
    "CWE-918": "high", "CWE-22": "high", "CWE-434": "high",
    "CWE-352": "medium", "CWE-287": "high", "CWE-306": "high",
    "CWE-200": "medium", "CWE-601": "medium", "CWE-611": "high",
    "CWE-502": "critical", "CWE-1333": "medium",
}

_CWE_RE = re.compile(r"(?i)cwe-(\d+)")


def cwe_severity(cwe: str) -> str:
    """Return a default severity hint for a CWE identifier."""
    match = _CWE_RE.search(cwe or "")
    if not match:
        return "medium"
    return CWE_SEVERITY.get(f"CWE-{match.group(1)}", "medium")


def derive_severity(vector: str | None = None,
                    cwe: str | None = None) -> dict:
    """Derive an explainable severity from a CVSS vector and/or CWE."""
    if vector:
        scored = score_vector(vector)
        return {"severity": scored["severity"], "score": scored["score"],
                "source": f"cvss-{scored['version']}", "detail": scored}
    if cwe:
        sev = cwe_severity(cwe)
        return {"severity": sev, "score": None, "source": "cwe",
                "detail": {"cwe": cwe}}
    return {"severity": "informational", "score": None, "source": "default",
            "detail": {}}


__all__ = ["score_vector", "cvss31_base", "cvss40_base", "derive_severity",
           "cwe_severity", "severity_from_score", "CWE_SEVERITY"]