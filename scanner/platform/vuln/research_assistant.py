"""Research assistant: confidence, explanation, validation, learning,
recommendations, and attack-path construction.

Sits on top of the understanding/hypothesis/mutation layers and the
existing finding/evidence/attack-path storage. Confidence rises only
with evidence (linked artifacts, behavioural oracles, validation
state); a WAF block or login page is inconclusive, never negative
evidence, so findings without proof stay "candidate" rather than being
downgraded to false positives.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ...core.db import Database
from .application_understanding import ApplicationUnderstandingEngine, endpoint_key
from .deep_assessment import flow_hypotheses
from .hypotheses import TestPlanner, generate_hypotheses

__all__ = ["ResearchAssistant", "assess_finding_dict"]

_CONF_BASE = {"critical": 75, "high": 65, "medium": 45, "low": 25,
              "info": 15, "informational": 15, "confirmed": 80,
              "candidate": 35, "unknown": 30}
_SEV_POINTS = {"critical": 10, "high": 8, "medium": 4, "low": 2,
               "informational": 0, "info": 0}


def _base_points(confidence) -> tuple[int, str]:
    if confidence is None:
        return 30, "no confidence recorded (default candidate grade)"
    if isinstance(confidence, (int, float)):
        value = float(confidence)
        points = int(value * 100) if value <= 1 else int(value)
        return max(0, min(100, points)), f"stored confidence {value}"
    text = str(confidence).strip().lower()
    if text in _CONF_BASE:
        return _CONF_BASE[text], f"stored confidence '{text}'"
    try:
        value = float(text)
        points = int(value * 100) if value <= 1 else int(value)
        return max(0, min(100, points)), f"stored confidence {text}"
    except ValueError:
        return 30, f"unrecognised confidence '{text}' (candidate grade)"


@dataclass
class ResearchAssistant:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    planner: TestPlanner = field(default_factory=TestPlanner)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> ResearchAssistant:
        return cls(db=db, program_id=program_id, cfg=cfg or {})

    # -- learning -------------------------------------------------------
    def adjustments(self) -> dict[str, int]:
        try:
            return self.db.learning_adjustments(self.program_id)
        except Exception:
            return {}

    def record_outcome(self, subject: str, outcome: str, delta: int = 0,
                       detail: str = "", actor: str = "analyst") -> int:
        """Record a validated outcome; clamped when applied."""
        return self.db.record_learning(self.program_id, subject, outcome,
                                       int(delta), detail, actor)

    # -- auth reasoning ---------------------------------------------------
    def auth_reasoning(self, limit: int = 2000) -> dict:
        engine = ApplicationUnderstandingEngine.for_program(
            self.db, self.program_id, self.cfg)
        observations = engine.auth_observations(limit=limit)
        if isinstance(observations, dict):
            obs_list = observations.get("observations") or []
            gaps = [str(g) for g in observations.get("gaps") or []]
        else:
            obs_list = list(observations or [])
            gaps = []
            for item in obs_list:
                text = str(item.get("observation") or "")
                low = text.lower()
                if int(item.get("confidence") or 100) < 70 and any(
                        marker in low for marker in
                        ("no ", "not observed", "unverified", "absent",
                         "missing")):
                    gaps.append(text)
        by_class: dict[str, list[str]] = {}
        try:
            profiles = self.db.list_endpoint_profiles(
                self.program_id, limit=limit)
        except Exception:
            profiles = []
        for profile in profiles:
            for cls in profile.get("classifications") or []:
                by_class.setdefault(cls, []).append(profile.get("url", ""))
        return {
            "observations": obs_list,
            "gaps": gaps,
            "login_endpoints": by_class.get("authentication", []),
            "registration_endpoints": by_class.get("registration", []),
            "password_reset_endpoints": by_class.get("password_reset", []),
            "logout_endpoints": by_class.get("session", []),
        }

    # -- profile / plan helpers -------------------------------------------
    def _profile_for(self, url: str) -> dict | None:
        if not url:
            return None
        try:
            row = self.db.get_endpoint_profile(self.program_id, url)
        except Exception:
            row = None
        if row:
            return row
        try:
            row = self.db.get_endpoint_profile(
                self.program_id, endpoint_key(url))
        except Exception:
            row = None
        if row:
            return row
        return None

    def explain_endpoint(self, url: str) -> dict:
        profile = self._profile_for(url)
        if profile is None:
            try:
                engine = ApplicationUnderstandingEngine.for_program(
                    self.db, self.program_id, self.cfg)
                profile = engine.profile_for_url(url)
            except Exception:
                profile = None
        if profile is None:
            return {"url": url, "profile": None, "hypotheses": [],
                    "plan": None,
                    "narrative": [(f"No profile could be built for {url} "
                                  "(not discovered by crawl/API inventory).")]}
        hyps = generate_hypotheses(profile)
        plan = self.planner.plan_for_profile(
            profile, hyps, adjustments=self.adjustments())
        mutations = []
        try:
            mutations = self.db.list_mutations(
                self.program_id, url=profile.get("url") or url, limit=20)
        except Exception:
            mutations = []
        narrative = [
            f"{profile.get('method', 'GET')} {profile.get('url')}",
            "Classified as: " + (", ".join(profile.get("classifications")
                                           or []) or "unknown")
            + f" (confidence {profile.get('confidence', 0)}%)",
            (f"Auth required: {profile.get('auth_required')}; "
            f"authorization expected: "
            f"{'yes' if profile.get('authorization_expected') else 'no'}; "
            f"sensitive data: {profile.get('sensitive_data')}"),
            (f"Risk: {profile.get('risk')} "
            f"(profile rationale: "
            f"{'; '.join(profile.get('rationale') or []) or 'n/a'})"),
        ]
        if hyps:
            narrative.append("Top hypotheses: " + "; ".join(
                f"{h['category']} ({h['priority']})" for h in hyps[:3]))
        if plan["steps"]:
            narrative.append("Next planned steps: " + "; ".join(
                s["step"] for s in plan["steps"][:3]))
        if mutations:
            changed = sum(1 for m in mutations if m.get("behavior_changed"))
            narrative.append(
                f"{len(mutations)} mutation(s) recorded, "
                f"{changed} changed behaviour")
        return {"url": profile.get("url") or url, "profile": profile,
                "hypotheses": hyps, "plan": plan, "mutations": mutations,
                "narrative": narrative}

    # -- finding confidence / validation ----------------------------------
    def _finding_context(self, finding: dict) -> dict:
        fid = finding.get("id")
        evidence_rows = []
        if fid:
            try:
                evidence_rows = self.db.list_evidence_records(
                    self.program_id, finding_id=int(fid), limit=50)
            except Exception:
                evidence_rows = []
        target = finding.get("target") or ""
        mutations = []
        for candidate in {target, endpoint_key(target) if target else ""}:
            if not candidate:
                continue
            try:
                rows = self.db.list_mutations(self.program_id,
                                              url=candidate, limit=50)
            except Exception:
                rows = []
            if rows:
                mutations = rows
                break
        return {"evidence": evidence_rows, "mutations": mutations}

    def assess_finding(self, finding: dict) -> dict:
        ctx = self._finding_context(finding)
        return assess_finding_dict(
            finding, ctx["evidence"], ctx["mutations"],
            adjustments=self.adjustments())

    def validate_finding(self, finding_id: int) -> dict:
        finding = self.db.get_finding(int(finding_id))
        if not finding:
            return {"finding_id": int(finding_id), "verdict": "not-found",
                    "checks": {}, "assessment": None}
        ctx = self._finding_context(finding)
        assessment = assess_finding_dict(
            finding, ctx["evidence"], ctx["mutations"],
            adjustments=self.adjustments())
        changed = [m for m in ctx["mutations"] if m.get("behavior_changed")]
        checks = {
            "has_evidence": bool(ctx["evidence"])
            or bool((finding.get("evidence") or "").strip()),
            "has_behavioral_oracle": bool(changed),
            "not_false_positive_marked": not bool(finding.get("fp_confirmed")),
            "not_rejected": (finding.get("workflow_status") or "").lower()
            not in {"rejected", "false-positive", "false_positive"},
            "confidence_grade": assessment["score"] >= 55,
        }
        if finding.get("fp_confirmed") or not checks["not_rejected"]:
            verdict = "false-positive-risk"
        elif checks["has_evidence"] and (
                checks["has_behavioral_oracle"]
                or len((finding.get("evidence") or "").strip()) > 50) \
                and assessment["score"] >= 55:
            verdict = "validated"
        elif checks["has_evidence"]:
            verdict = "candidate"
        else:
            verdict = "insufficient-evidence"
        return {"finding_id": int(finding_id),
                "title": finding.get("title", ""),
                "target": finding.get("target", ""),
                "verdict": verdict, "checks": checks,
                "assessment": assessment,
                "evidence_count": len(ctx["evidence"]),
                "behavior_changed_mutations": len(changed)}

    def explain_finding(self, finding_id: int) -> dict:
        finding = self.db.get_finding(int(finding_id))
        if not finding:
            return {"finding_id": int(finding_id), "finding": None,
                    "narrative": ["Finding not found."]}
        assessment = self.assess_finding(finding)
        validation = self.validate_finding(int(finding_id))
        target = finding.get("target") or ""
        endpoint = self.explain_endpoint(target) if target else None
        narrative = [
            f"Finding #{finding.get('id')}: {finding.get('title')}",
            (f"Class: {finding.get('class') or 'n/a'}; "
            f"severity: {finding.get('severity')}; "
            f"status: {finding.get('status')} / "
            f"{finding.get('workflow_status')}"),
            f"Confidence {assessment['score']}/100 "
            f"({assessment['label']}): " + "; ".join(
                f"{f['factor']} {f['points']:+d}" for f in assessment["factors"]),
            (f"Validation verdict: {validation['verdict']} "
            f"(evidence={validation['evidence_count']}, "
            f"behaviour-changing mutations="
            f"{validation['behavior_changed_mutations']})"),
        ]
        if finding.get("evidence"):
            narrative.append(
                "Stored evidence: " + str(finding["evidence"])[:300])
        if endpoint and endpoint.get("profile"):
            narrative.append("Endpoint context: " + " ".join(
                endpoint["narrative"][:3]))
        next_steps: list[str] = []
        if endpoint and endpoint.get("plan"):
            next_steps = [s["step"] for s in endpoint["plan"]["steps"][:5]]
        if validation["verdict"] == "insufficient-evidence":
            next_steps.append(
                "Attach evidence (baseline/mutated request-response pair "
                "with a behavioural oracle) before promoting this finding")
        return {"finding_id": int(finding_id), "finding": finding,
                "assessment": assessment, "validation": validation,
                "endpoint": endpoint, "next_steps": next_steps,
                "narrative": narrative}

    # -- attack chain -------------------------------------------------------
    def build_attack_chain(self, finding_id: int | None = None,
                           url: str | None = None,
                           name: str | None = "") -> dict:
        finding = self.db.get_finding(int(finding_id)) if finding_id else None
        target_url = url or (finding.get("target") if finding else "") or ""
        profile = self._profile_for(target_url)
        if profile is None and target_url:
            try:
                engine = ApplicationUnderstandingEngine.for_program(
                    self.db, self.program_id, self.cfg)
                profile = engine.profile_for_url(target_url)
            except Exception:
                profile = None
        host = urlsplit(target_url).hostname or target_url or "unknown"
        chain_name = name or (
            f"Chain: {host} -> finding #{finding_id}" if finding_id
            else f"Chain: {target_url}")
        hyps = generate_hypotheses(profile) if profile else []
        top_hyp = hyps[0] if hyps else None
        mutations = []
        if target_url:
            try:
                mutations = self.db.list_mutations(
                    self.program_id, url=target_url, limit=10) or \
                    self.db.list_mutations(
                        self.program_id, url=endpoint_key(target_url),
                        limit=10)
            except Exception:
                mutations = []
        changed = [m for m in mutations if m.get("behavior_changed")]
        score = 0.0
        sev = (finding or {}).get("severity") or ""
        score += {"critical": 60, "high": 45, "medium": 30,
                  "low": 15}.get(str(sev).lower(), 10)
        if changed:
            score += 25
        if profile and profile.get("risk") == "critical":
            score += 15
        path_id = self.db.create_attack_path(
            self.program_id, chain_name, score=min(100.0, score),
            metadata={"target_url": target_url,
                      "finding_id": finding_id,
                      "built_by": "research_assistant"})
        nodes: dict[str, int] = {}
        edges: list[tuple[str, str, str]] = []
        order = 0

        def node(key: str, ntype: str, label: str, severity: str = "info",
                 finding_ref: int | None = None,
                 metadata: dict | None = None) -> int:
            nonlocal order
            nid = self.db.add_attack_path_node(
                path_id, ntype, label, severity=severity,
                finding_id=finding_ref, metadata=metadata or {},
                order=order)
            order += 1
            nodes[key] = nid
            return nid

        node("asset", "asset", host, "info",
             metadata={"hostname": host})
        edges.append(("asset", "endpoint", "exposes"))
        node("endpoint", "endpoint", target_url or host,
             (profile or {}).get("risk") or "info",
             metadata={"classifications":
                       (profile or {}).get("classifications") or []})
        if top_hyp:
            node("hypothesis", "hypothesis",
                 f"{top_hyp['category']}: {top_hyp['statement'][:120]}",
                 "high" if top_hyp["priority"] >= 80 else "medium",
                 metadata={"category": top_hyp["category"],
                           "priority": top_hyp["priority"]})
            edges.append(("endpoint", "hypothesis", "suggests"))
        for i, param in enumerate(
                [p for p in (profile or {}).get("params") or []
                 if p.get("sensitivity") == "high"][:5]):
            key = f"param{i}"
            node(key, "parameter", str(param.get("name", "?")),
                 "high", metadata={"kind": param.get("kind")})
            edges.append(("endpoint", key, "accepts"))
        ev_keys: list[str] = []
        for i, mut in enumerate(changed[:5]):
            key = f"mutation{i}"
            node(key, "mutation",
                 f"{mut.get('kind')}: {mut.get('description', '')[:80]}",
                 "high",
                 metadata={"mutation_id": mut.get("id"),
                           "diff": mut.get("diff_summary")})
            src = "hypothesis" if "hypothesis" in nodes else "endpoint"
            edges.append((src, key, "validated_by"))
            if mut.get("evidence_id"):
                ekey = f"evidence{i}"
                node(ekey, "evidence", f"evidence #{mut['evidence_id']}",
                     "medium",
                     metadata={"evidence_id": mut["evidence_id"]})
                edges.append((key, ekey, "recorded_as"))
                ev_keys.append(ekey)
        if finding:
            node("finding", "finding",
                 f"#{finding.get('id')} {finding.get('title', '')}"[:160],
                 str(finding.get("severity") or "info"),
                 finding_ref=int(finding["id"]))
            anchor = ev_keys[-1] if ev_keys else (
                "mutation0" if "mutation0" in nodes else "endpoint")
            edges.append((anchor, "finding", "supports"))
        for src, dst, relation in edges:
            if src in nodes and dst in nodes:
                self.db.add_attack_path_edge(path_id, nodes[src], nodes[dst],
                                             relation)
        full = self.db.get_attack_path_full(path_id) or {}
        return {"path_id": path_id, "name": chain_name,
                "score": full.get("score", score),
                "nodes": full.get("nodes") or [],
                "edges": full.get("edges") or [],
                "target_url": target_url}

    # -- bulk build ---------------------------------------------------------
    def build_all(self, limit_profiles: int = 2000,
                  max_recommendations: int = 200) -> dict:
        engine = ApplicationUnderstandingEngine.for_program(
            self.db, self.program_id, self.cfg)
        built = engine.build_profiles(limit=limit_profiles)
        profiles = self.db.list_endpoint_profiles(
            self.program_id, limit=limit_profiles)
        adjustments = self.adjustments()
        planner = TestPlanner()
        hyp_count = 0
        candidates: list[tuple[int, str, str, str]] = []  # priority, url, text, why
        auth = {}
        try:
            auth = self.auth_reasoning(limit=limit_profiles)
        except Exception:
            auth = {}
        for profile in profiles:
            try:
                host = urlsplit(profile.get("url") or "").hostname or ""
                profile["services"] = (
                    self.db.list_network_services(
                        self.program_id, host, limit=200)
                    if host else [])
            except Exception:
                profile["services"] = []
            hyps = generate_hypotheses(profile)
            for hyp in hyps:
                try:
                    self.db.add_hypothesis(
                        self.program_id, profile["url"], hyp["category"],
                        hyp["statement"], rationale=hyp["rationale"],
                        suggested_validation=hyp["suggested_validation"],
                        priority=hyp["priority"] + int(
                            adjustments.get(hyp["category"], 0)),
                        signals=hyp["signals"], profile_id=profile.get("id"))
                    hyp_count += 1
                except Exception:
                    pass
                if hyp["priority"] >= 75:
                    candidates.append((
                        hyp["priority"], profile["url"],
                        (f"Validate {hyp['category']}: "
                        f"{hyp['suggested_validation']}"),
                        hyp["statement"]))
            plan = planner.plan_for_profile(profile, hyps,
                                            adjustments=adjustments)
            if profile.get("risk") in {"critical", "high"} and plan["steps"]:
                top = plan["steps"][0]
                candidates.append((
                    top["priority"], profile["url"],
                    f"Run planned step '{top['step']}' via {top['engine']}"
                    + (" (authorization required)" 
                       if top["authorized_required"] else ""),
                    top["reason"]))
        # Cross-endpoint flow hypotheses (inferred state machines). These
        # need every profile at once, so they cannot come from the
        # per-profile generate_hypotheses() loop above.
        flow_count = 0
        try:
            profiles_by_url = {p.get("url"): p for p in profiles}
            for hyp in flow_hypotheses(profiles):
                try:
                    anchor = profiles_by_url.get(hyp.get("url") or "")
                    self.db.add_hypothesis(
                        self.program_id, hyp.get("url") or "",
                        hyp["category"], hyp["statement"],
                        rationale=hyp["rationale"],
                        suggested_validation=hyp["suggested_validation"],
                        priority=hyp["priority"] + int(
                            adjustments.get(hyp["category"], 0)),
                        signals=hyp["signals"],
                        profile_id=(anchor or {}).get("id"))
                    flow_count += 1
                    hyp_count += 1
                except Exception:
                    pass
                if hyp["priority"] >= 75:
                    candidates.append((
                        hyp["priority"], hyp.get("url") or "",
                        (f"Validate {hyp['category']}: "
                         f"{hyp['suggested_validation']}"),
                        hyp["statement"]))
        except Exception:
            pass
        for gap in (auth.get("gaps") or [])[:20]:
            candidates.append((72, "auth", f"Close auth gap: {gap}",
                               "authentication observation"))
        candidates.sort(key=lambda c: -c[0])
        rec_count = 0
        for priority, ref, text, why in candidates[:max_recommendations]:
            kind = "auth" if ref == "auth" else "endpoint"
            try:
                self.db.add_recommendation(self.program_id, kind, ref, text,
                                           rationale=why, priority=priority)
                rec_count += 1
            except Exception:
                pass
        return {"profiles_built": built.get("built", 0),
                "by_classification": built.get("by_classification", {}),
                "by_risk": built.get("by_risk", {}),
                "hypotheses": hyp_count,
                "flow_hypotheses": flow_count,
                "recommendations": rec_count,
                "auth_gaps": (auth.get("gaps") or []),
                "learning_adjustments": adjustments}


def assess_finding_dict(finding: dict, evidence_rows: list[dict],
                        mutations: list[dict],
                        adjustments: dict[str, int] | None = None) -> dict:
    """Confidence rises only with evidence; see module docstring."""
    factors: list[dict] = []

    def add(name: str, points: int, note: str) -> None:
        factors.append({"factor": name, "points": int(points),
                        "note": note})

    base, note = _base_points(finding.get("confidence"))
    add("stored confidence", base, note)
    sev = str(finding.get("severity") or "").lower()
    if sev in _SEV_POINTS:
        add("severity/exploitability", _SEV_POINTS[sev],
            f"severity '{sev}'")
    n_ev = len(evidence_rows or [])
    ev_text = str(finding.get("evidence") or "")
    if n_ev >= 3:
        add("linked evidence", 15, f"{n_ev} evidence artifacts linked")
    elif n_ev == 2:
        add("linked evidence", 10, "2 evidence artifacts linked")
    elif n_ev == 1:
        add("linked evidence", 8, "1 evidence artifact linked")
    else:
        add("linked evidence", -15, "no linked evidence artifacts")
    if len(ev_text.strip()) > 50:
        add("evidence text", 5, "substantive stored evidence text")
    changed = [m for m in (mutations or []) if m.get("behavior_changed")]
    if changed:
        add("behavioural oracle", 10,
            f"{len(changed)} mutation(s) changed behaviour")
    wf = str(finding.get("workflow_status") or "").lower()
    if wf in {"confirmed", "validated"}:
        add("validation state", 10, f"workflow_status '{wf}'")
    elif wf in {"rejected", "false-positive", "false_positive"}:
        add("validation state", -30, f"workflow_status '{wf}'")
    if finding.get("fp_confirmed"):
        add("false positive", -40, "marked fp_confirmed")
    adjustments = adjustments or {}
    subject = str(finding.get("class") or finding.get("vuln_class") or "")
    adj = int(adjustments.get(subject, 0))
    if adj:
        add("learned adjustment", adj,
            f"historical outcomes for '{subject}'")
    score = sum(f["points"] for f in factors)
    if finding.get("fp_confirmed"):
        score = min(score, 20)
    score = max(0, min(100, score))
    if finding.get("fp_confirmed"):
        label = "likely-false-positive"
    elif score >= 75:
        label = "high-confidence"
    elif score >= 55:
        label = "likely"
    elif score >= 35:
        label = "candidate"
    else:
        label = "insufficient-evidence"
    return {"score": score, "label": label, "factors": factors,
            "adjustment": adj}
