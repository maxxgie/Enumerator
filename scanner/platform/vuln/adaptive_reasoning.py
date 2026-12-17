"""Adaptive assessment reasoning engine (continuous loop driver).

Layers over the existing research stores instead of replacing them:
endpoint profiles, security hypotheses, request mutations, findings/
validation (ResearchAssistant), learning records, recommendations and
the TestPlanner. One ``run_cycle`` performs:

    observe    -- build context from stored profiles/hypotheses/
                  mutations/findings/learning (no requests sent)
    reason     -- correlate evidence per hypothesis/finding, derive a
                  unified validation stage, and detect stale
                  recommendations
    prioritise -- rank next actions by likelihood x evidence x
                  historical recurrence (normalised learning)
    investigate-- advance hypothesis lifecycles (open -> investigating
                  -> validating -> validated/confirmed, or rejected)
                  via ``Database.set_hypothesis_status``
    validate   -- stage findings observation/candidate/likely/
                  validated/confirmed using existing verdicts
    learn      -- record outcomes idempotently under normalised
                  ``category:<category>`` subjects so repeated cycles
                  never double-count the same outcome

Every decision is written to the ``reasoning_decisions`` ledger with
its rationale, evidence references and rejected alternatives, so any
ranking or transition can be explained. Nothing here sends requests or
bypasses executor authorization gates; planner steps keep their
``authorized_required`` flags untouched.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import cast
from urllib.parse import urlparse

from ...core.db import Database
from .application_understanding import endpoint_key
from .hypotheses import _PLAN_MAP, TestPlanner, generate_hypotheses
from .research_assistant import ResearchAssistant

__all__ = [
    "STAGES",
    "AdaptiveReasoningEngine",
    "canonical_adjustment_key",
    "stage_for_verdict",
]

STAGES = ("observation", "candidate", "likely", "validated",
          "confirmed", "false_positive")

_TERMINAL_HYPOTHESIS = {"rejected", "closed", "done"}
_HYP_RANK = {"open": 0, "investigating": 1, "testing": 1, "validating": 2,
             "validated": 3, "confirmed": 4}
_DENIED_OUTCOMES = {"denied", "false-positive", "false_positive",
                    "rejected", "not-vulnerable"}
_VERDICT_DELTAS = {"validated": 2, "candidate": 0,
                   "insufficient-evidence": -1, "false-positive-risk": -3}

# (engine, kind) planner step -> owning hypothesis category (first wins,
# mirroring _PLAN_MAP declaration order).
_PLANNER_CATEGORY: dict[tuple[str, str], str] = {}
for _cat, _specs in _PLAN_MAP.items():
    for _spec in _specs:
        _PLANNER_CATEGORY.setdefault((_spec["engine"], _spec["kind"]), _cat)

_CHAIN_RANK = {}
for _rank, _cats in enumerate((
        {"authentication_enforcement", "authentication_strength",
         "authorization_missing", "admin_authorization_missing",
         "api_authorization_surface", "graphql_introspection_and_authz"},
        {"injection_surface", "reflected_xss_surface", "stored_xss_surface",
         "ssrf_surface", "path_traversal", "open_redirect",
         "file_upload_validation", "csrf", "session_invalidation",
         "password_reset_abuse"},
        {"mass_assignment_privilege"},
        {"information_disclosure"},
)):
    for _c in _cats:
        _CHAIN_RANK[_c] = _rank


def canonical_adjustment_key(subject: str) -> str | None:
    """Map any legacy learning subject onto the key consumers read.

    ``category:<cat>`` (adaptive writer) unwraps to ``<cat>``;
    ``planner:<engine>:<kind>`` maps to its owning hypothesis category
    (the key TestPlanner looks up); ``monitoring:<type>`` unwraps to the
    finding class; per-finding subjects return ``None`` (history, not a
    category adjustment); anything else passes through unchanged so
    analyst-recorded flat keys keep working.
    """
    subject = str(subject or "")
    if subject.startswith("category:"):
        return subject[len("category:"):] or None
    if subject.startswith("planner:"):
        parts = subject.split(":")
        if len(parts) >= 3:
            return _PLANNER_CATEGORY.get((parts[1], parts[2]))
        return None
    if subject.startswith("finding:"):
        return None
    if subject.startswith("monitoring:"):
        return subject[len("monitoring:"):] or None
    return subject or None


def stage_for_verdict(verdict: str, score: int | None = None,
                      checks: dict | None = None,
                      workflow_status: str = "") -> str:
    """Unified validation stage for an existing ResearchAssistant verdict."""
    checks = checks or {}
    score = int(score or 0)
    wf = str(workflow_status or "").lower()
    if verdict == "false-positive-risk":
        return "false_positive"
    if verdict == "validated":
        if checks.get("has_behavioral_oracle") and (
                score >= 75 or wf == "confirmed"):
            return "confirmed"
        return "validated"
    if verdict == "candidate":
        return "likely" if score >= 55 else "candidate"
    # insufficient-evidence / not-found / unknown
    if score >= 35 and checks.get("has_evidence"):
        return "candidate"
    return "observation"


@dataclass
class AdaptiveReasoningEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> AdaptiveReasoningEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    def _assistant(self) -> ResearchAssistant:
        return ResearchAssistant.for_program(self.db, self.program_id,
                                             self.cfg)

    # -- normalised, idempotent learning -----------------------------------
    def normalized_adjustments(self, clamp: int = 40) -> dict[str, int]:
        """Legacy + adaptive learning subjects merged onto consumer keys."""
        totals: dict[str, int] = {}
        for rec in self.db.list_learning(self.program_id, limit=5000):
            key = canonical_adjustment_key(str(rec.get("subject") or ""))
            if not key:
                continue
            totals[key] = totals.get(key, 0) + int(rec.get("delta") or 0)
        return {k: max(-clamp, min(clamp, v)) for k, v in totals.items()}

    def category_outcomes(self) -> dict[str, str]:
        """Latest outcome per canonical category (newest records first)."""
        out: dict[str, str] = {}
        for rec in self.db.list_learning(self.program_id, limit=5000):
            key = canonical_adjustment_key(str(rec.get("subject") or ""))
            if key and key not in out:
                out[key] = str(rec.get("outcome") or "")
        return out

    def record_outcome(self, category: str, outcome: str, delta: int = 0,
                       detail: str = "", actor: str = "adaptive") -> dict:
        """Idempotently record one category outcome.

        The same (category, outcome, detail) is never applied twice, so
        repeated adaptive cycles cannot saturate adjustments the way
        unconditional ``record_learning`` calls did.
        """
        subject = f"category:{category}"
        for rec in self.db.list_learning(self.program_id, limit=5000):
            if (rec.get("subject") == subject
                    and rec.get("outcome") == outcome
                    and (rec.get("detail") or "") == detail):
                return {"id": rec["id"], "recorded": False,
                        "subject": subject}
        rid = self.db.record_learning(self.program_id, subject, outcome,
                                      int(delta), detail, actor)
        return {"id": rid, "recorded": True, "subject": subject}

    def _record_finding_outcome(self, finding_id: int, verdict: str,
                                klass: str, delta: int) -> bool:
        """Idempotent per-finding + per-class learning for a verdict."""
        subject = f"finding:{finding_id}"
        latest = None
        for rec in self.db.list_learning(self.program_id, limit=5000):
            if rec.get("subject") == subject:
                latest = rec
                break
        if latest is not None and latest.get("outcome") == verdict:
            return False
        self.db.record_learning(self.program_id, subject, verdict, delta=0,
                                detail=f"adaptive stage verdict={verdict}",
                                actor="adaptive")
        if klass:
            outcome = f"validated:{verdict}"
            already = any(
                r.get("subject") == klass and r.get("outcome") == outcome
                and (r.get("detail") or "") == f"finding:{finding_id}"
                for r in self.db.list_learning(self.program_id, limit=5000))
            if not already:
                self.db.record_learning(
                    self.program_id, klass, outcome, delta=delta,
                    detail=f"finding:{finding_id}", actor="adaptive")
        return True

    # -- shared assessment context ------------------------------------------
    def _profile_for(self, url: str) -> dict | None:
        if not url:
            return None
        for candidate in (url, endpoint_key(url)):
            try:
                row = self.db.get_endpoint_profile(self.program_id,
                                                   candidate)
            except Exception:
                row = None
            if row:
                return row
        return None

    def _mutations_for(self, *urls: str) -> list[dict]:
        seen: dict[int, dict] = {}
        for url in urls:
            if not url:
                continue
            try:
                rows = self.db.list_mutations(self.program_id, url=url,
                                              limit=100)
            except Exception:
                rows = []
            for row in rows:
                seen[row["id"]] = row
        return list(seen.values())

    def build_context(self, url: str | None = None,
                      limit: int = 500) -> dict:
        """One correlated view over profiles/hypotheses/findings/learning."""
        profiles = self.db.list_endpoint_profiles(self.program_id,
                                                  limit=limit)
        hypotheses = self.db.list_hypotheses(self.program_id, limit=limit)
        findings = self.db.list_findings(limit=limit,
                                         program_id=self.program_id)
        if url:
            profiles = [p for p in profiles if p.get("url") == url]
            hypotheses = [h for h in hypotheses if h.get("url") == url]
            findings = [f for f in findings
                        if url in str(f.get("target") or "")]
        mutations = self._mutations_for(url or "")
        if not url:
            try:
                mutations = self.db.list_mutations(self.program_id,
                                                   limit=limit)
            except Exception:
                mutations = []
        auth_gaps: list[str] = []
        try:
            auth_gaps = list(self._assistant().auth_reasoning(
                limit=limit).get("gaps") or [])
        except Exception:
            auth_gaps = []
        net_services: list[dict] = []
        net_exposures: list[dict] = []
        try:
            host = urlparse(url).hostname if url else None
            net_services = self.db.list_network_services(
                self.program_id, host, limit=limit)
            net_exposures = self.db.list_network_exposures(
                self.program_id, host, limit=limit)
        except Exception:
            net_services, net_exposures = [], []
        return {
            "program_id": self.program_id,
            "url": url,
            "profiles": len(profiles),
            "hypotheses": len(hypotheses),
            "hypotheses_by_status": dict(Counter(
                h.get("status") or "open" for h in hypotheses)),
            "findings": len(findings),
            "mutations": len(mutations),
            "behavior_changed_mutations": sum(
                1 for m in mutations if m.get("behavior_changed")),
            "open_recommendations": len(self.db.list_recommendations(
                self.program_id, status="open", limit=1000)),
            "adjustments": self.normalized_adjustments(),
            "auth_gaps": auth_gaps[:20],
            "network_services": len(net_services),
            "network_exposures": len(net_exposures),
            "network_high_risk_services": sum(
                1 for s in net_services
                if s.get("risk_level") in ("high", "critical")),
            "network_service_names": sorted(
                {cast(str, s.get("service")) for s in net_services
                 if s.get("service")})[:20],
        }

    # -- validation staging ---------------------------------------------------
    def stage_finding(self, finding_id: int, record: bool = True) -> dict:
        finding = self.db.get_finding(int(finding_id))
        if not finding:
            return {"finding_id": int(finding_id), "verdict": "not-found",
                    "stage": None, "previous_stage": None, "score": None}
        validation = self._assistant().validate_finding(int(finding_id))
        assessment = validation.get("assessment") or {}
        score = assessment.get("score")
        stage = stage_for_verdict(
            validation.get("verdict") or "", score,
            validation.get("checks") or {},
            str(finding.get("workflow_status") or ""))
        previous = None
        priors = self.db.list_reasoning_decisions(
            self.program_id, kind="validation_stage",
            subject_kind="finding", subject_ref=f"finding:{finding_id}",
            limit=1)
        if priors:
            previous = priors[0].get("decision")
        rec = self._record_finding_outcome(
            int(finding_id), validation.get("verdict") or "",
            str(finding.get("class") or ""),
            _VERDICT_DELTAS.get(validation.get("verdict") or "", 0)) \
            if record else False
        if record:
            factors = "; ".join(
                f"{f.get('factor')} {int(f.get('points') or 0):+d}"
                for f in assessment.get("factors") or [])
            self.db.record_reasoning_decision(
                self.program_id, "validation_stage", "finding",
                f"finding:{finding_id}", stage,
                confidence=int(score or 0),
                rationale=(f"verdict={validation.get('verdict')} "
                           f"score={score} factors: {factors}"),
                evidence_refs=[f"finding:{finding_id}"],
                alternatives=[s for s in STAGES if s != stage])
        return {"finding_id": int(finding_id),
                "verdict": validation.get("verdict"), "stage": stage,
                "previous_stage": previous, "score": score,
                "checks": validation.get("checks") or {},
                "recorded": bool(rec)}

    # -- hypothesis lifecycle -------------------------------------------------
    def transition_hypotheses(self, record: bool = True,
                              limit: int = 500) -> list[dict]:
        """Advance/reject hypotheses from correlated stored evidence."""
        outcomes = self.category_outcomes()
        findings = self.db.list_findings(limit=limit,
                                         program_id=self.program_id)
        by_target: dict[str, list[dict]] = {}
        for f in findings:
            by_target.setdefault(str(f.get("target") or ""), []).append(f)
        stage_cache: dict[int, str | None] = {}

        def finding_stage(fid: int) -> str | None:
            if fid not in stage_cache:
                stage_cache[fid] = self.stage_finding(
                    fid, record=False).get("stage")
            return stage_cache[fid]

        transitions: list[dict] = []
        for hyp in self.db.list_hypotheses(self.program_id, limit=limit):
            current = str(hyp.get("status") or "open")
            url = str(hyp.get("url") or "")
            category = str(hyp.get("category") or "")
            muts = self._mutations_for(url, endpoint_key(url) if url else "")
            changed = [m for m in muts if m.get("behavior_changed")]
            refs = [f"mutation:{m['id']}" for m in changed[:5]]
            target = None
            reason = ""
            matched_by_id = {f["id"]: f for f in
                             (by_target.get(url) or []) + (
                                 by_target.get(endpoint_key(url)) or []
                                 if url else []) if f.get("id")}
            matched = list(matched_by_id.values())
            stages = [finding_stage(int(f["id"])) for f in matched if f.get("id")]
            finding_refs = [f"finding:{f['id']}" for f in matched[:5]]
            if "confirmed" in stages:
                target, reason = "confirmed", \
                    "linked finding staged confirmed"
                refs += finding_refs
            elif "validated" in stages:
                target, reason = "validated", \
                    "linked finding staged validated"
                refs += finding_refs
            elif outcomes.get(category) in _DENIED_OUTCOMES and not changed \
                    and current not in _TERMINAL_HYPOTHESIS:
                target, reason = "rejected", (
                    f"latest category outcome "
                    f"'{outcomes.get(category)}' with no behaviour change")
            elif len(changed) >= 2:
                target, reason = "validating", (
                    f"{len(changed)} behaviour-changing mutations")
            elif changed:
                target, reason = "investigating", (
                    "behaviour-changing mutation observed")
            elif muts:
                target, reason = "investigating", (
                    f"{len(muts)} mutation(s) recorded for endpoint")
            if not target or target == current:
                continue
            if current in _TERMINAL_HYPOTHESIS:
                continue
            if _HYP_RANK.get(target, 0) < _HYP_RANK.get(current, 0):
                continue
            applied = False
            if record:
                applied = self.db.set_hypothesis_status(int(hyp["id"]),
                                                        target)
                self.db.record_reasoning_decision(
                    self.program_id, "hypothesis_transition", "hypothesis",
                    f"hypothesis:{hyp['id']}", f"{current}->{target}",
                    confidence=int(hyp.get("priority") or 0),
                    rationale=reason, evidence_refs=refs,
                    alternatives=[s for s in ("open", "investigating",
                                              "validating", "validated",
                                              "confirmed", "rejected")
                                  if s != target])
            transitions.append({
                "hypothesis_id": hyp["id"], "url": url,
                "category": category, "from": current, "to": target,
                "reason": reason, "evidence_refs": refs,
                "applied": bool(applied)})
        return transitions

    # -- recommendation closure ------------------------------------------------
    def close_recommendations(self, record: bool = True,
                              limit: int = 1000) -> list[dict]:
        """Close/dismiss open recommendations whose subject resolved."""
        done_urls = {h.get("url") for h in self.db.list_hypotheses(
            self.program_id, limit=1000)
            if str(h.get("status") or "") in {"validated", "confirmed"}}
        closed: list[dict] = []
        for rec in self.db.list_recommendations(self.program_id,
                                                status="open", limit=limit):
            ref = str(rec.get("subject_ref") or "")
            new_status = None
            reason = ""
            if ref.startswith("finding:"):
                try:
                    fid = int(ref.split(":", 1)[1])
                except ValueError:
                    fid = None
                if fid is not None:
                    stage = self.stage_finding(fid, record=False).get("stage")
                    if stage in {"validated", "confirmed"}:
                        new_status, reason = "closed", \
                            f"finding staged {stage}"
                    elif stage == "false_positive":
                        new_status, reason = "dismissed", \
                            "finding staged false_positive"
            elif rec.get("subject_kind") == "endpoint" and ref in done_urls:
                new_status, reason = "closed", \
                    "endpoint hypothesis validated/confirmed"
            if not new_status:
                continue
            applied = False
            if record:
                applied = self.db.set_recommendation_status(
                    int(rec["id"]), new_status)
                self.db.record_reasoning_decision(
                    self.program_id, "recommendation_closure",
                    "recommendation", f"recommendation:{rec['id']}",
                    new_status,
                    confidence=int(rec.get("priority") or 0),
                    rationale=reason,
                    evidence_refs=[ref] if ref else [],
                    alternatives=["open"])
            closed.append({"recommendation_id": rec["id"],
                           "subject_ref": ref, "to": new_status,
                           "reason": reason, "applied": bool(applied)})
        return closed

    # -- prioritisation ---------------------------------------------------------
    def prioritize(self, limit: int = 20, record: bool = True,
                   finding_limit: int = 100) -> dict:
        """Rank next actions: base priority + correlated evidence +
        historical recurrence + profile risk, with factor breakdowns."""
        adjustments = self.normalized_adjustments()
        outcomes = self.category_outcomes()
        hypotheses = self.db.list_hypotheses(self.program_id, limit=1000)
        cat_counts = Counter(h.get("category") or "" for h in hypotheses)
        items: list[dict] = []
        rejected: list[dict] = []

        def factor(name: str, points: int, note: str) -> dict:
            return {"factor": name, "points": int(points), "note": note}

        for hyp in hypotheses:
            status = str(hyp.get("status") or "open")
            if status in _TERMINAL_HYPOTHESIS or status == "confirmed":
                rejected.append({"kind": "hypothesis",
                                 "subject_ref": f"hypothesis:{hyp['id']}",
                                 "reason": f"terminal status '{status}'"})
                continue
            url = str(hyp.get("url") or "")
            category = str(hyp.get("category") or "")
            factors = [factor("base priority",
                              int(hyp.get("priority") or 50),
                              f"hypothesis priority ({status})")]
            muts = self._mutations_for(url, endpoint_key(url) if url else "")
            changed = [m for m in muts if m.get("behavior_changed")]
            if changed:
                factors.append(factor(
                    "correlated evidence",
                    10 + (5 if len(changed) >= 2 else 0),
                    f"{len(changed)} behaviour-changing mutation(s)"))
            adj = int(adjustments.get(category, 0))
            if adj:
                factors.append(factor("historical recurrence", adj,
                                      f"learned adjustment for '{category}'"))
            recur = min(10, max(0, cat_counts.get(category, 1) - 1) * 2)
            if recur:
                factors.append(factor(
                    "cross-endpoint recurrence", recur,
                    f"category seen on {cat_counts[category]} endpoint(s)"))
            profile = self._profile_for(url)
            risk = str((profile or {}).get("risk") or "")
            if risk == "critical":
                factors.append(factor("profile risk", 10, "critical profile"))
            elif risk == "high":
                factors.append(factor("profile risk", 5, "high profile"))
            host = urlparse(url).hostname or ""
            if host:
                try:
                    exposures = self.db.list_network_exposures(
                        self.program_id, host, limit=50)
                except Exception:
                    exposures = []
                if exposures:
                    max_score = max(int(e.get("score") or 0)
                                    for e in exposures)
                    points = min(25, max_score // 4)
                    if points:
                        factors.append(factor(
                            "network exposure", points,
                            f"max exposure score {max_score} on {host} "
                            f"({len(exposures)} exposed service(s))"))
            if status in {"investigating", "validating"}:
                factors.append(factor("in motion", 5,
                                      f"already '{status}'"))
            if outcomes.get(category) in _DENIED_OUTCOMES and not changed:
                factors.append(factor(
                    "negative history", -20,
                    f"latest outcome '{outcomes.get(category)}'"))
            score = max(0, min(100, sum(f["points"] for f in factors)))
            items.append({
                "kind": "hypothesis", "hypothesis_id": hyp["id"],
                "category": category, "url": url, "status": status,
                "score": score, "factors": factors,
                "evidence_refs": [f"mutation:{m['id']}" for m in changed[:5]],
                "next_evidence_needed": (
                    "behaviour-changing mutation or oracle read-back"
                    if not changed else
                    "second independent oracle / linked evidence artifact")})

        for finding in self.db.list_findings(limit=finding_limit,
                                             program_id=self.program_id):
            staged = self.stage_finding(int(finding["id"]), record=False)
            score = int(staged.get("score") or 0)
            factors = [factor("validation score", score,
                              f"verdict={staged.get('verdict')} "
                              f"stage={staged.get('stage')}")]
            items.append({
                "kind": "finding", "finding_id": finding["id"],
                "category": str(finding.get("class") or ""), "url": str(
                    finding.get("target") or ""),
                "status": staged.get("stage"), "score": score,
                "factors": factors,
                "evidence_refs": [f"finding:{finding['id']}"],
                "next_evidence_needed": (
                    "promote evidence/oracle to reach validated"
                    if staged.get("stage") not in {"validated", "confirmed"}
                    else "analyst confirmation to close")})

        items.sort(key=lambda i: (-i["score"], i["kind"],
                                  str(i.get("url") or "")))
        top = items[:limit]
        cutoff = top[-1]["score"] if top else 0
        for item in items[limit:limit + 10]:
            rejected.append({
                "kind": item["kind"],
                "subject_ref": (f"hypothesis:{item.get('hypothesis_id')}"
                                if item["kind"] == "hypothesis"
                                else f"finding:{item.get('finding_id')}"),
                "reason": f"score {item['score']} below cutoff {cutoff}"})
        if record:
            for rank, item in enumerate(top, 1):
                refs = (f"hypothesis:{item['hypothesis_id']}"
                        if item["kind"] == "hypothesis"
                        else f"finding:{item['finding_id']}")
                self.db.record_reasoning_decision(
                    self.program_id, "prioritization", item["kind"], refs,
                    f"rank:{rank} score={item['score']}",
                    confidence=item["score"],
                    rationale="; ".join(
                        f"{f['factor']} {f['points']:+d} ({f['note']})"
                        for f in item["factors"]),
                    evidence_refs=item["evidence_refs"],
                    alternatives=[r["subject_ref"] for r in rejected[:5]])
        next_actions = self._next_actions(top)
        return {"ranked": top, "alternatives_rejected": rejected,
                "next_actions": next_actions}

    def _next_actions(self, top: list[dict]) -> list[dict]:
        out: list[dict] = []
        planner = TestPlanner()
        for item in top[:5]:
            if item["kind"] != "hypothesis":
                continue
            profile = self._profile_for(str(item.get("url") or ""))
            if not profile:
                continue
            plan = planner.plan_for_profile(
                profile, adjustments=self.normalized_adjustments())
            for step in (plan.get("steps") or [])[:2]:
                out.append({"url": item.get("url"), "step": step["step"],
                            "engine": step["engine"], "kind": step["kind"],
                            "authorized_required": bool(
                                step["authorized_required"]),
                            "priority": step["priority"]})
        return out

    # -- multi-stage hypothesis chain -------------------------------------------
    def chain_for_url(self, url: str) -> dict:
        """Order one endpoint's hypotheses into an investigation chain.

        Authentication/authorization prerequisites first, then attack
        surface, then privilege/workflow abuse (incl. business-logic
        state/payment steps), then disclosure. Pure reasoning over the
        stored profile; falls back to persisted hypotheses.
        """
        profile = self._profile_for(url)
        if profile:
            hyps = generate_hypotheses(profile)
            params = [str(p.get("name") or "")
                      for p in profile.get("params") or []]
        else:
            hyps = [{"category": h.get("category"),
                     "statement": h.get("statement"),
                     "priority": h.get("priority"),
                     "rationale": h.get("rationale")}
                    for h in self.db.list_hypotheses(self.program_id,
                                                     url=url, limit=200)]
            params = []
        chain: list[dict] = []
        for hyp in hyps:
            cat = str(hyp.get("category") or "")
            rank = _CHAIN_RANK.get(cat, 2)
            if cat.startswith("business_logic_"):
                rank = 3
            chain.append({
                "step": len(chain) + 1, "category": cat,
                "statement": hyp.get("statement"),
                "priority": hyp.get("priority"), "stage_rank": rank,
                "rationale": hyp.get("rationale")})
        chain.sort(key=lambda c: (c["stage_rank"], -(c["priority"] or 0)))
        for i, entry in enumerate(chain, 1):
            entry["step"] = i
        links = [[chain[i]["category"], chain[i + 1]["category"],
                  "prerequisite_of"]
                 for i in range(len(chain) - 1)]
        return {"url": url, "chain": chain, "links": links,
                "parameters": params}

    # -- one full cycle ------------------------------------------------------------
    def run_cycle(self, record: bool = True, limit: int = 20,
                  finding_limit: int = 100) -> dict:
        """observe -> reason -> prioritise -> investigate -> validate -> learn.

        Stages every finding (bounded), transitions hypotheses, closes
        resolved recommendations, records idempotent learning, ranks
        next actions and persists the decision ledger. Sends no
        requests; execution remains with the existing engines/gates.
        """
        stages = [self.stage_finding(int(f["id"]), record=record)
                  for f in self.db.list_findings(
                      limit=finding_limit, program_id=self.program_id)
                  if f.get("id")]
        transitions = self.transition_hypotheses(record=record)
        closed = self.close_recommendations(record=record)
        ranked = self.prioritize(limit=limit, record=record)
        context = self.build_context(limit=500)
        narrative = [
            (f"Adaptive cycle: {len(stages)} finding(s) staged, "
             f"{len(transitions)} hypothesis transition(s), "
             f"{len(closed)} recommendation(s) closed."),
            f"Top action: {ranked['ranked'][0]['kind']} "
            f"{ranked['ranked'][0].get('category')} "
            f"(score {ranked['ranked'][0]['score']})"
            if ranked["ranked"] else "No ranked actions.",
        ]
        return {"context": context, "stages": stages,
                "transitions": transitions, "closed_recommendations": closed,
                "ranked": ranked["ranked"],
                "alternatives_rejected": ranked["alternatives_rejected"],
                "next_actions": ranked["next_actions"],
                "narrative": narrative}
