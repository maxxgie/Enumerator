"""Risk assessment — severity, confidence, impact, exploitability, priority."""

from __future__ import annotations

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]

# Services whose takeover enables cookie/OAuth attacks score higher impact.
HIGH_IMPACT_SERVICES = {"github pages", "heroku", "netlify", "vercel", "firebase hosting",
                        "aws s3", "azure app service", "google cloud storage"}


def score(result: dict) -> dict:
    status = result.get("status")
    proof_level = (result.get("proof") or {}).get("level")
    if status not in ("vulnerable", "needs_manual_verification"):
        return {"severity": "informational", "confidence": 0, "impact": 0,
                "exploitability": 0, "priority": 0}

    service = (result.get("matched_service") or "").lower()
    conf = result.get("confidence")
    conf_score = {"high": 90, "medium": 60, "low": 30}.get(conf or "", 20)

    impact = 80 if service in HIGH_IMPACT_SERVICES else 50
    exploitability = 85 if conf == "high" else 45

    if status == "needs_manual_verification":
        conf_score = min(conf_score, 50)
    if proof_level == "confirmed":
        conf_score = max(conf_score, 85)
    elif proof_level == "probable":
        conf_score = max(conf_score, 65)
    elif proof_level == "manual":
        conf_score = min(conf_score, 55)

    total = round(conf_score * 0.4 + impact * 0.35 + exploitability * 0.25)
    if total >= 85:
        severity = "critical"
    elif total >= 70:
        severity = "high"
    elif total >= 50:
        severity = "medium"
    elif total >= 30:
        severity = "low"
    else:
        severity = "informational"

    return {"severity": severity, "confidence": conf_score, "impact": impact,
            "exploitability": exploitability, "priority": total}


def enrich(results: list[dict]) -> list[dict]:
    for r in results:
        r["risk"] = score(r)
    return results