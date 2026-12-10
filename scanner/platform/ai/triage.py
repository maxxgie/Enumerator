"""AI-assisted triage over the research platform.

Wraps the existing ``AI`` client (OpenAI-compatible chat with heuristic
fallback) and the deterministic research engines. Safety rules:

- LLM use is opt-in: it runs only when ``AI.enabled()`` (API key present
  and not explicitly disabled via ``ai_enabled=false``).
- Verdicts and payloads are never decided by the model. Validation
  verdicts come from ``ResearchAssistant.validate_finding``; payload
  suggestions are an allowlisted re-ranking of ``PayloadGenerator``
  canary values. The LLM may only add rationale text.
- Anything sent to the model is redacted and truncated; finding evidence
  is passed through ``evidence.redact`` and capped.
- Without a key (or when disabled) every operation degrades to the
  deterministic heuristic path.

Natural-language queries are answered by a deterministic intent router
over stored program data; the LLM may add a narrative summary of the
structured result but never replaces it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

import httpx

from ...core.db import Database
from ..vuln.evidence import redact
from ..vuln.mutation import PayloadGenerator
from ..vuln.research_assistant import ResearchAssistant
from .ai import AI

_EVIDENCE_CAP = 500


@dataclass
class AITriage:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    transport: httpx.BaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    transport: httpx.BaseTransport | None = None
                    ) -> "AITriage":
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   transport=transport)

    def _ai(self) -> AI:
        return AI(self.cfg, transport=self.transport)

    def _assistant(self) -> ResearchAssistant:
        return ResearchAssistant.for_program(self.db, self.program_id,
                                             self.cfg)

    def _llm(self, prompt: str) -> str | None:
        ai = self._ai()
        if not ai.enabled():
            return None
        return ai._chat(prompt)

    @staticmethod
    def _finding_brief(finding: dict) -> str:
        evidence = redact(str(finding.get("evidence") or ""))[:_EVIDENCE_CAP]
        return json.dumps({
            "title": finding.get("title", ""),
            "class": finding.get("class", ""),
            "severity": finding.get("severity", ""),
            "status": finding.get("status", ""),
            "target": finding.get("target", ""),
            "evidence": evidence,
        }, default=str)

    # -- explain -------------------------------------------------------------
    def explain_finding(self, finding_id: int) -> dict:
        assistant = self._assistant()
        explained = assistant.explain_finding(int(finding_id))
        narrative = explained.get("narrative") or []
        finding = self.db.get_finding(int(finding_id)) or {}
        llm_text = self._llm(
            "Explain this security finding's risk, evidence quality and "
            "next validation step in 3 short paragraphs. Do not invent "
            "facts beyond the JSON.\n" + self._finding_brief(finding))
        if llm_text:
            return {"finding_id": int(finding_id), "source": "llm",
                    "text": llm_text, "narrative": narrative,
                    "verdict": (explained.get("validation") or {})
                    .get("verdict")}
        return {"finding_id": int(finding_id), "source": "heuristic",
                "text": "\n".join(str(n) for n in narrative),
                "narrative": narrative,
                "verdict": (explained.get("validation") or {}).get("verdict")}

    # -- validate (verdict stays deterministic) ------------------------------
    def validate_finding(self, finding_id: int) -> dict:
        result = self._assistant().validate_finding(int(finding_id))
        finding = self.db.get_finding(int(finding_id)) or {}
        rationale = self._llm(
            "Critique the evidence quality for this finding in 2-3 "
            "sentences. Do not change the verdict.\n"
            + self._finding_brief(finding)
            + f"\nDeterministic verdict: {result.get('verdict')} "
              f"score: {(result.get('assessment') or {}).get('score')}")
        result["llm_rationale"] = rationale
        result["source"] = "llm" if rationale else "heuristic"
        return result

    # -- payloads (allowlisted re-ranking only) ------------------------------
    def suggest_payloads(self, context: str, value_sample: str = "",
                         count: int = 3) -> dict:
        base = PayloadGenerator().values_for(context, value_sample, count)
        llm_text = self._llm(
            "Rank these security-test canary values for the parameter "
            "context by test value. Reply with the values only, one per "
            f"line, using only these values: {json.dumps(base)}")
        if llm_text:
            ranked = [line.strip().strip('-.*"\' ') for line in
                      llm_text.splitlines()]
            ordered = [v for v in ranked if v in base]
            ordered += [v for v in base if v not in ordered]
            return {"context": context, "source": "llm",
                    "values": ordered[:count]}
        return {"context": context, "source": "heuristic", "values": base}

    # -- natural-language query (deterministic router) -----------------------
    def query(self, question: str) -> dict:
        text = (question or "").lower()
        result: dict = {"question": question, "source": "heuristic"}
        m = re.search(r"finding\s+#?(\d+)", text)
        if "calibration" in text:
            from ..vuln.calibration import CalibrationEngine

            result.update(intent="calibration",
                          data=CalibrationEngine.for_program(
                              self.db, self.program_id, self.cfg)
                          .calibration_view(limit=200))
        elif "regression" in text:
            from ..monitoring.bridge import MonitoringBridge

            bridge = MonitoringBridge.for_program(self.db, self.program_id,
                                                  self.cfg)
            delta = bridge.delta_latest()
            result.update(intent="regressions",
                          data={"available": delta.get("available"),
                                "summary": delta.get("summary"),
                                "regressions": [f.get("type") for f in
                                                bridge.regressions(delta)]
                                if delta.get("available") else []})
        elif m:
            result.update(intent="finding_validation",
                          data=self.validate_finding(int(m.group(1))))
            result.pop("source", None)
            result["source"] = "llm" if result["data"].get("llm_rationale") \
                else "heuristic"
            return result
        elif "false positive" in text or "false-positive" in text:
            rows = [f for f in self.db.list_findings(
                limit=500, program_id=self.program_id)
                if f.get("fp_confirmed")]
            result.update(intent="false_positives",
                          data={"count": len(rows), "findings": [
                              {"id": r["id"], "title": r.get("title"),
                               "class": r.get("class")} for r in rows]})
        elif "hypotheses" in text or "hypothesis" in text:
            rows = self.db.list_hypotheses(self.program_id, status="open",
                                           limit=50)
            result.update(intent="hypotheses",
                          data={"count": len(rows), "hypotheses": [
                              {"url": r.get("url"),
                               "category": r.get("category"),
                               "priority": r.get("priority")} for r in rows]})
        elif "unvalidated" in text or "insufficient" in text:
            from ..vuln.calibration import CalibrationEngine

            out = CalibrationEngine.for_program(
                self.db, self.program_id, self.cfg).revalidate_program(
                    limit=200, record=False)
            result.update(intent="unvalidated",
                          data={"verdicts": out["verdicts"],
                                "insufficient": out["verdicts"].get(
                                    "insufficient-evidence", 0)})
        elif "recommendation" in text:
            rows = self.db.list_recommendations(self.program_id,
                                                status="open", limit=50)
            result.update(intent="recommendations",
                          data={"count": len(rows), "recommendations": [
                              {"subject_ref": r.get("subject_ref"),
                               "priority": r.get("priority"),
                               "recommendation": r.get("recommendation")}
                              for r in rows]})
        else:
            severity = next((s for s in ("critical", "high", "medium",
                                         "low", "informational")
                             if s in text), None)
            if severity and "finding" in text:
                rows = self.db.list_findings(limit=500, severity=severity,
                                             program_id=self.program_id)
                result.update(intent="findings_by_severity",
                              data={"severity": severity,
                                    "count": len(rows), "findings": [
                                        {"id": r["id"],
                                         "title": r.get("title"),
                                         "class": r.get("class"),
                                         "target": r.get("target")}
                                        for r in rows]})
            else:
                result.update(intent="unknown", data={
                    "capabilities": [
                        "calibration overview",
                        "regressions since previous scan",
                        "validate finding <id>",
                        "false positives",
                        "open hypotheses",
                        "unvalidated findings",
                        "open recommendations",
                        "<severity> findings",
                    ]})
                return result
        data_text = json.dumps(result.get("data") or {}, default=str)[:2000]
        narrative = self._llm(
            "Summarize this security-program query result in 2-3 "
            f"sentences:\n{data_text}")
        if narrative:
            result["narrative"] = narrative
            result["source"] = "llm"
        return result


__all__ = ["AITriage"]
