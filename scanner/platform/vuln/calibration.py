"""Regression re-validation and per-program calibration.

``ResearchAssistant.validate_finding`` assesses one finding on demand and
persists nothing. This module adds the batch + feedback loop:

- ``revalidate_program`` re-runs validation over the program's findings,
  compares each verdict with the previous recorded verdict for that
  finding (drift detection), writes learning outcomes (per-finding
  history plus a small per-class adjustment), and raises recommendations
  when a verdict changed.
- ``calibration_view`` aggregates validation verdicts, false-positive
  rates, per-class score/verdict breakdowns, learning adjustments and
  hypothesis/recommendation counts into one per-program view.

All persistence goes through existing tables (learning records,
recommendations). Finding statuses themselves are never auto-changed;
verdict changes surface as recommendations for an analyst.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ...core.db import Database
from .research_assistant import ResearchAssistant

# Small, clamped (±40 in learning_adjustments) per-class deltas so repeated
# validation rounds calibrate scores without runaway feedback.
_VERDICT_DELTAS = {
    "validated": 2,
    "candidate": 0,
    "insufficient-evidence": -1,
    "false-positive-risk": -3,
}


@dataclass
class CalibrationEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "CalibrationEngine":
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def _assistant(self) -> ResearchAssistant:
        return ResearchAssistant.for_program(self.db, self.program_id,
                                             self.cfg)

    def _findings(self, limit: int) -> list[dict]:
        return self.db.list_findings(limit=limit,
                                     program_id=self.program_id)

    def _previous_verdicts(self) -> dict[int, str]:
        """Latest recorded verdict per finding id from learning history."""
        latest: dict[int, str] = {}
        for rec in self.db.list_learning(self.program_id, limit=5000):
            subject = str(rec.get("subject") or "")
            if subject.startswith("finding:"):
                try:
                    fid = int(subject.split(":", 1)[1])
                except ValueError:
                    continue
                # list_learning is newest-first; first seen wins.
                latest.setdefault(fid, str(rec.get("outcome") or ""))
        return latest

    # -- batch re-validation ----------------------------------------------
    def revalidate_program(self, limit: int = 500,
                           record: bool = True) -> dict:
        assistant = self._assistant()
        previous = self._previous_verdicts()
        verdicts: Counter = Counter()
        changed: list[dict] = []
        checked = 0
        for finding in self._findings(limit):
            fid = int(finding["id"])
            result = assistant.validate_finding(fid)
            verdict = result.get("verdict") or "not-found"
            verdicts[verdict] += 1
            checked += 1
            prior = previous.get(fid)
            drift = prior is not None and prior != verdict
            if drift:
                changed.append({"finding_id": fid,
                                "title": finding.get("title", ""),
                                "class": finding.get("class", ""),
                                "previous": prior, "current": verdict,
                                "score": (result.get("assessment") or {})
                                .get("score")})
            if not record:
                continue
            self.db.record_learning(
                self.program_id, f"finding:{fid}", verdict, delta=0,
                detail=f"revalidate drift={drift} prior={prior} "
                       f"score={(result.get('assessment') or {}).get('score')}",
                actor="calibration")
            klass = finding.get("class") or "finding"
            self.db.record_learning(
                self.program_id, klass, f"validated:{verdict}",
                delta=_VERDICT_DELTAS.get(verdict, 0),
                detail=f"finding:{fid}", actor="calibration")
            if drift:
                self.db.add_recommendation(
                    self.program_id, "finding_revalidation",
                    f"finding:{fid}",
                    f"Validation verdict changed {prior} -> {verdict}; "
                    "review evidence and status.",
                    rationale=f"score={(result.get('assessment') or {}).get('score')}",
                    priority=70)
        return {"checked": checked, "verdicts": dict(verdicts),
                "changed": changed, "recorded": bool(record)}

    # -- calibration view ---------------------------------------------------
    def calibration_view(self, limit: int = 500) -> dict:
        assistant = self._assistant()
        findings = self._findings(limit)
        verdicts: Counter = Counter()
        by_class: dict[str, dict] = defaultdict(
            lambda: {"total": 0, "verdicts": Counter(), "score_sum": 0,
                     "score_count": 0, "fp_confirmed": 0})
        for finding in findings:
            result = assistant.validate_finding(int(finding["id"]))
            verdict = result.get("verdict") or "not-found"
            verdicts[verdict] += 1
            entry = by_class[finding.get("class") or "finding"]
            entry["total"] += 1
            entry["verdicts"][verdict] += 1
            score = (result.get("assessment") or {}).get("score")
            if isinstance(score, (int, float)):
                entry["score_sum"] += float(score)
                entry["score_count"] += 1
            if finding.get("fp_confirmed"):
                entry["fp_confirmed"] += 1
        class_rows = []
        for klass, entry in sorted(by_class.items()):
            avg = (entry["score_sum"] / entry["score_count"]
                   if entry["score_count"] else None)
            class_rows.append({
                "class": klass, "total": entry["total"],
                "verdicts": dict(entry["verdicts"]),
                "fp_confirmed": entry["fp_confirmed"],
                "avg_score": round(avg, 1) if avg is not None else None})
        total = len(findings)
        fp_total = sum(1 for f in findings if f.get("fp_confirmed"))
        hypotheses = self.db.list_hypotheses(self.program_id, limit=5000)
        recommendations = self.db.list_recommendations(
            self.program_id, status="open", limit=5000)
        return {
            "program_id": self.program_id,
            "findings_total": total,
            "fp_confirmed": fp_total,
            "fp_rate": round(fp_total / total, 3) if total else 0.0,
            "verdicts": dict(verdicts),
            "validated_share": (round(verdicts.get("validated", 0) / total, 3)
                                if total else 0.0),
            "by_class": class_rows,
            "adjustments": self.db.learning_adjustments(self.program_id),
            "hypotheses_by_status": dict(Counter(
                h.get("status") or "open" for h in hypotheses)),
            "open_recommendations": len(recommendations),
            "learning_records": len(
                self.db.list_learning(self.program_id, limit=5000)),
        }


__all__ = ["CalibrationEngine"]
