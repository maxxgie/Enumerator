"""Assessment reasoning integration (Phase 6).

The reasoning coordinator answers, over the shared knowledge model:

- what is known (knowledge kinds with records),
- what is unknown (contract-required inputs no module has produced),
- what evidence exists (findings, evidence records, candidates),
- what requires further investigation (open hypotheses, pending
  validations),
- which modules should run next (planner-ready contracts, in
  contract order),
- which findings require validation (candidate queue).

It composes the existing adaptive reasoning engine
(``AdaptiveReasoningEngine.run_cycle`` in dry-run/record mode) rather
than replacing it, and persists its assessment as a reasoning
decision via ``Database.record_reasoning_decision`` so later cycles
can compare. Modules provide evidence and capabilities; the
coordinator decides how information is used.
"""

from __future__ import annotations

from .events import DEFAULT_BUS, PlatformEventBus
from .intelligence import IntelligenceCorrelator
from .knowledge import KnowledgeService
from .planner import plan_modules, plan_stages
from .registry import DEFAULT_REGISTRY, ModuleRegistry, ensure_builtins

_VALIDATION_STATUSES = ("candidate", "validating", "investigating")


class AssessmentReasoner:
    def __init__(self, db, registry: ModuleRegistry | None = None,
                 bus: PlatformEventBus | None = None) -> None:
        self.db = db
        self.bus = bus or DEFAULT_BUS
        self.registry = registry or ensure_builtins(db, DEFAULT_REGISTRY)
        self.knowledge = KnowledgeService(db, self.bus)
        self.intelligence = IntelligenceCorrelator(db, self.bus)

    def assess(self, program_id: int, record: bool = True,
               correlate: bool = True,
               source_path: str | None = None) -> dict:
        """Assess current understanding and recommend next steps."""
        if correlate:
            try:
                self.intelligence.correlate_snapshot(program_id)
            except Exception:
                pass
        snapshot = self.knowledge.snapshot(program_id)
        counts = {kind: section["count"]
                  for kind, section in snapshot["kinds"].items()}
        known = sorted(k for k, c in counts.items() if c > 0)
        known_set = set(known)

        gaps: list[dict] = []
        ready: list[str] = []
        for contract in self.registry.list():
            required = {spec.kind for spec in contract.inputs
                        if spec.required}
            if not required:
                continue
            missing = sorted(required - known_set)
            if missing:
                gaps.append({"module": contract.name,
                             "missing": missing})
            else:
                ready.append(contract.name)
        gaps.sort(key=lambda g: g["module"])
        ready_set = set(ready)
        try:
            stage_order = [name for name in plan_stages(self.registry)
                           if name in ready_set]
        except Exception:
            stage_order = sorted(ready_set)
        try:
            module_plan = [name for name in
                           plan_modules(self.registry,
                                        capabilities=known_set or None)
                           if name in ready_set]
        except Exception:
            module_plan = sorted(ready_set)

        validation_queue: list[dict] = []
        for status in _VALIDATION_STATUSES:
            try:
                rows = self.db.list_vuln_candidates(
                    program_id, status=status, limit=200)
            except Exception:
                rows = []
            validation_queue.extend(rows)
        try:
            open_hypotheses = self.db.list_hypotheses(
                program_id, status="open", limit=200)
        except Exception:
            open_hypotheses = []
        adaptive: dict = {}
        try:
            from ..vuln.adaptive_reasoning import AdaptiveReasoningEngine

            engine = AdaptiveReasoningEngine(self.db, program_id)
            cycle = engine.run_cycle(record=record, limit=20,
                                     finding_limit=100)
            adaptive = {"next_actions": cycle.get("next_actions", [])[:5],
                        "ranked": cycle.get("ranked", [])[:5]}
        except Exception as exc:  # reasoning must not crash assessment
            adaptive = {"error": str(exc)}

        deep_assessment: dict = {}
        try:
            from ..vuln.deep_assessment import DeepAssessmentEngine

            deep_out = DeepAssessmentEngine(self.db, program_id).run(
                record=record, limit=2000)
            deep_assessment = {
                "profiles": deep_out.get("profiles", 0),
                "boundaries": deep_out.get("boundaries", 0),
                "by_sink": deep_out.get("by_sink", {}),
                "hypotheses": deep_out.get("hypotheses", 0),
                "flow_hypotheses": deep_out.get("flow_hypotheses", 0),
                "flows": deep_out.get("flows", 0),
                "decisions_recorded": deep_out.get("decisions_recorded", 0),
                "annotated_profiles": deep_out.get("annotated_profiles", 0),
                "top_boundaries": (deep_out.get("top_boundaries")
                                   or [])[:5],
            }
        except Exception as exc:  # reasoning must not crash assessment
            deep_assessment = {"error": str(exc)}

        source_assessment: dict = {}
        try:
            from ..source_assessment import SourceAssessmentEngine

            src_engine = SourceAssessmentEngine(self.db, program_id)
            if source_path:
                src_out = src_engine.analyse(source_path, record=record)
                source_assessment = {
                    "files_scanned": src_out.get("files_scanned", 0),
                    "routes_found": src_out.get("routes_found", 0),
                    "sinks_found": src_out.get("sinks_found", 0),
                    "sinks_tainted": src_out.get("sinks_tainted", 0),
                    "correlated_sinks": src_out.get("correlated_sinks", 0),
                    "by_category": src_out.get("by_category", {}),
                    "hypotheses_recorded": src_out.get(
                        "hypotheses_recorded", 0),
                    "decisions_recorded": src_out.get(
                        "decisions_recorded", 0),
                    "top_sinks": (src_out.get("top_sinks") or [])[:5],
                }
            else:
                source_assessment = {
                    "skipped": True,
                    "reason": "no source_path supplied"}
            source_assessment["stored"] = src_engine.summary()["counts"]
        except Exception as exc:  # reasoning must not crash assessment
            source_assessment = {"error": str(exc)}

        result = {
            "program_id": program_id,
            "known": known,
            "counts": counts,
            "unknown_gaps": gaps,
            "ready_modules": sorted(ready_set),
            "next_stages": stage_order,
            "module_plan": module_plan,
            "validation_queue": [
                {"id": c.get("id"),
                 "vuln_class": c.get("vuln_class") or c.get("class"),
                 "location": c.get("location"), "status": c.get("status"),
                 "confidence": c.get("confidence")}
                for c in validation_queue],
            "open_hypotheses": [
                {"id": h.get("id"), "url": h.get("url"),
                 "category": h.get("category"),
                 "statement": h.get("statement"),
                 "priority": h.get("priority")}
                for h in open_hypotheses],
            "recommendations": self.intelligence.recommendations(program_id),
            "adaptive": adaptive,
            "deep_assessment": deep_assessment,
            "source_assessment": source_assessment,
        }
        if record:
            try:
                result["decision_id"] = self.db.record_reasoning_decision(
                    program_id, "assessment", "program", str(program_id),
                    "assess",
                    confidence=50,
                    rationale=(f"known={','.join(known) or 'none'}; "
                               f"gaps={len(gaps)}; "
                               f"ready={len(ready_set)}; "
                               f"validation={len(validation_queue)}"),
                    evidence_refs=[f"candidate:{c.get('id')}"
                                   for c in validation_queue[:10]
                                   if c.get("id") is not None]
                    + [f"hypothesis:{h.get('id')}"
                       for h in open_hypotheses[:10]
                       if h.get("id") is not None])
            except Exception:
                result["decision_id"] = None
        return result
