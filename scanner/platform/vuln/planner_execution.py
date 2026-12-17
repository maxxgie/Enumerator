"""Execute TestPlanner steps through the existing engines.

The planner (``hypotheses.TestPlanner``) produces per-endpoint step lists
naming an engine + kind. This module is the execution half: it dispatches
each step to the real executor already in the codebase and applies the
gates in order:

1. Planner gate — steps marked ``authorized_required`` never run unless
   the caller passes ``authorized=True`` (canary/opt-in only).
2. Executor gate — each engine re-checks its own authorization and
   state-changing config (``csrf.state_changing``,
   ``business_logic.state_changing``, mutation method safety); a skipped
   executor result is reported, never overridden.
3. Steps with no per-endpoint programmatic executor (``manual``,
   ``security_module``, ``mutation:cookie_replay``) are reported as
   skipped with the reason instead of being silently dropped or faked.
   Security modules run program/root-scoped via ``SecurityEngine`` and
   remain gated by their ``ENUMERATOR_ENABLE_*`` env vars.

Transport/requester injection mirrors the other engines so execution is
testable offline. Candidate outcomes are recorded as learning history.
"""

from __future__ import annotations

from typing import Any, cast

from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from ...core.db import Database
from .hypotheses import TestPlanner

_ACCESS_KINDS = {"idor", "bola", "vertical", "horizontal"}
_STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


@dataclass
class PlannerExecutor:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    transport: httpx.AsyncBaseTransport | None = None
    requester: object | None = None  # callable for VulnResearchEngine.audit

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None,
                    requester=None) -> PlannerExecutor:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   transport=transport, requester=requester)

    # -- plan sources --------------------------------------------------------
    def plan_for_url(self, url: str, method: str = "GET") -> dict | None:
        from .application_understanding import ApplicationUnderstandingEngine

        engine = ApplicationUnderstandingEngine.for_program(
            self.db, self.program_id, self.cfg)
        profile = engine.profile_for_url(url, method=method)
        if not profile:
            try:
                engine.build_profiles()
            except Exception:
                pass
            profile = engine.profile_for_url(url, method=method)
        if not profile:
            return None
        adjustments = self.db.learning_adjustments(self.program_id)
        return TestPlanner().plan_for_profile(profile,
                                              adjustments=adjustments)

    def plans_for_program(self, limit: int = 50) -> list[dict]:
        profiles = self.db.list_endpoint_profiles(self.program_id,
                                                  limit=limit)
        adjustments = self.db.learning_adjustments(self.program_id)
        planner = TestPlanner()
        return [planner.plan_for_profile(p, adjustments=adjustments)
                for p in profiles]

    # -- execution -----------------------------------------------------------
    async def execute_plan(self, plan: dict, authorized: bool = False,
                           record: bool = True,
                           max_steps: int | None = None) -> dict:
        steps = list(plan.get("steps") or [])
        if max_steps is not None:
            steps = steps[:max_steps]
        cache: dict[str, object] = {}
        results = []
        for step in steps:
            results.append(await self._execute_step(plan, step, authorized,
                                                    record, cache))
        return {
            "url": plan.get("url", ""),
            "method": plan.get("method", "GET"),
            "authorized": bool(authorized),
            "executed": sum(1 for r in results if r["status"] == "executed"),
            "blocked": sum(1 for r in results if r["status"] == "blocked"),
            "skipped": sum(1 for r in results if r["status"] == "skipped"),
            "errors": sum(1 for r in results if r["status"] == "error"),
            "steps": results,
        }

    async def execute_plans(self, plans: list[dict],
                            authorized: bool = False, record: bool = True,
                            max_steps: int | None = None) -> list[dict]:
        out = []
        for plan in plans:
            out.append(await self.execute_plan(plan, authorized=authorized,
                                               record=record,
                                               max_steps=max_steps))
        return out

    def _base(self, plan: dict, step: dict, status: str) -> dict:
        return {"step": step.get("step", ""),
                "engine": step.get("engine", ""),
                "kind": step.get("kind", ""),
                "url": plan.get("url", ""),
                "priority": step.get("priority"),
                "status": status}

    def _record_outcome(self, step: dict, detail: dict) -> None:
        if detail.get("status") == "candidate" or detail.get("candidate_id"):
            self.db.record_learning(
                self.program_id,
                f"planner:{step.get('engine')}:{step.get('kind')}",
                "candidate", delta=0,
                detail=str(detail.get("url") or detail.get("target") or ""))

    async def _execute_step(self, plan: dict, step: dict, authorized: bool,
                            record: bool, cache: dict) -> dict:
        result = self._base(plan, step, "executed")
        engine_name, kind = step.get("engine", ""), step.get("kind", "")
        if step.get("authorized_required") and not authorized:
            result.update(status="blocked",
                          reason="authorization required (pass authorized=True; "
                                 "canary accounts/opt-in only)")
            return result
        try:
            if engine_name == "manual":
                result.update(status="skipped",
                              reason=f"manual step: {step.get('step')}")
            elif engine_name == "security_module":
                result.update(status="skipped",
                              reason=(f"security module '{kind}' runs "
                                      "program-scoped via the security "
                                      "workflow (SecurityEngine) and is "
                                      "gated by its ENUMERATOR_ENABLE_* "
                                      "env var; no per-endpoint executor"))
            elif engine_name == "mutation":
                result.update(await self._step_mutation(plan, step,
                                                        authorized, record))
            elif engine_name == "csrf":
                result.update(await self._step_csrf(plan, step, authorized,
                                                    record, cache))
            elif engine_name == "access_control":
                result.update(await self._step_access(plan, step,
                                                      authorized, cache))
            elif engine_name == "business_logic":
                result.update(await self._step_business(plan, step,
                                                        authorized, cache))
            elif engine_name == "vuln_research":
                result.update(await self._step_vuln_research(plan, step,
                                                             authorized,
                                                             record, cache))
            else:
                result.update(status="skipped",
                              reason=f"no executor for {engine_name}:{kind}")
        except Exception as exc:  # never let one step kill the plan run
            result.update(status="error", reason=f"{type(exc).__name__}: {exc}")
        if result["status"] == "executed":
            self._record_outcome(step, result.get("detail") or {})
        return result

    # -- per-engine dispatch -------------------------------------------------
    async def _step_mutation(self, plan, step, authorized, record) -> dict:
        from .mutation import (
            MUTATORS,
            MutationEngine,
            RequestSpec,
            cookie_tamper,
            encoding_mutation,
            param_value_mutation,
            strip_auth,
        )

        kind = step.get("kind", "")
        if kind not in MUTATORS:
            return {"status": "skipped",
                    "reason": f"no programmatic mutator for '{kind}' "
                              "(session-lifecycle review)"}
        engine = MutationEngine.for_program(self.db, self.program_id,
                                            self.cfg, transport=cast(Any, self.transport))
        url = plan.get("url") or ""
        method = plan.get("method") or "GET"
        base = RequestSpec(method=method, url=url)
        mutated = base
        target: str | None = None
        if kind == "strip_auth":
            mutated = strip_auth(base)
        elif kind in {"encoding_mutation", "param_value"}:
            # Parameter-targeted mutators need a concrete parameter from
            # the stored profile (planner steps carry none): path-like
            # parameters for canonicalisation differentials, opaque /
            # client-unverified parameters for single-field tamper.
            profile = None
            try:
                profile = self.db.get_endpoint_profile(
                    self.program_id, url, method=method)
            except Exception:
                profile = None
            params = [p for p in ((profile or {}).get("params") or [])
                      if isinstance(p, dict) and p.get("name")]
            if kind == "encoding_mutation":
                cand = next(
                    (p for p in params
                     if p.get("kind") in {"path", "filename", "redirect"}
                     or p.get("location") == "path"), None)
                if cand is None:
                    return {"status": "skipped",
                            "reason": "no path-like parameter in stored profile "
                                      "for encoding differential"}
                name = str(cand["name"])
                base.params = {name: str(cand.get("value_sample") or "test")}
                mutated = encoding_mutation(base, name)
                target = name
            else:  # param_value: opaque-state single-field tamper
                from .deep_assessment import _OPAQUE_NAME_RE

                def _is_opaque(p: dict) -> bool:
                    boundary = p.get("trust_boundary") or {}
                    signals = " ".join(boundary.get("signals") or [])
                    return bool(_OPAQUE_NAME_RE.search(str(p.get("name") or ""))
                                or "opaque/encoded" in signals
                                or boundary.get("source_trust") == "client_unverified")

                cand = next((p for p in params if _is_opaque(p)), None) \
                    or (params[0] if params else None)
                if cand is None:
                    return {"status": "skipped",
                            "reason": "no opaque-state parameter in stored "
                                      "profile to tamper"}
                name = str(cand["name"])
                sample = str(cand.get("value_sample") or "testvalue1")
                flipped = (sample[:-1] + ("0" if not sample.endswith("0") else "1")
                           if sample else "tampered")
                location = str(cand.get("location") or "").lower()
                itype = str(cand.get("input_type") or cand.get("type") or "").lower()
                if location == "cookie" or (location == "form" and itype == "hidden"
                                            and sample):
                    base.headers = {"Cookie": f"{name}={sample}"}
                    mutated = cookie_tamper(base, name, flipped)
                else:
                    base.params = {name: sample}
                    mutated = param_value_mutation(base, name, flipped)
                target = name
        out = engine.execute(mutated, kind, description=step.get("step", ""),
                             authorized=authorized, record=record,
                             baseline_spec=base.copy())
        if out.get("blocked"):
            return {"status": "blocked", "reason": out.get("reason", "")}
        diff = out.get("diff") or {}
        return {"detail": {"executed": True,
                           "parameter": target,
                           "mutation_id": out.get("mutation_id"),
                           "behavior_changed": diff.get("behavior_changed"),
                           "meaningfulness": diff.get("meaningfulness"),
                           "status": out.get("status")}}

    async def _step_csrf(self, plan, step, authorized, record, cache) -> dict:
        from .csrf import CsrfEngine

        kind = step.get("kind", "")
        if "csrf" not in cache:
            cache["csrf"] = CsrfEngine.for_program(
                self.db, self.program_id, self.cfg, transport=self.transport)
        engine = cache["csrf"]
        url = plan.get("url") or ""
        if kind == "analyze":
            out = engine.analyze(promote=record)
            mine = [r for r in out.get("results") or []
                    if _same_url((r.get("target") or {}).get("action_url")
                                 or (r.get("target") or {}).get("url"), url)]
            status = "candidate" if any(r["status"] == "candidate"
                                        for r in mine) else "clear"
            return {"detail": {"status": status, "targets": len(mine),
                               "reasons": [r["reasons"] for r in mine]}}
        if kind == "probe_exploit":
            target = next((t for t in engine.discover_targets(limit=200)
                           if _same_url(t.get("action_url"), url)), None)
            if not target:
                return {"status": "skipped",
                        "reason": "no discovered form target for this URL"}
            out = await engine.probe_exploit(
                target.get("url") or url, target["action_url"],
                authorized=authorized)
            if out.get("status") == "skipped":
                return {"status": "skipped", "reason": out.get("reason", "")}
            return {"detail": {"status": out.get("status"),
                               "candidate_id": out.get("candidate_id")}}
        return {"status": "skipped", "reason": f"unknown csrf kind '{kind}'"}

    async def _step_access(self, plan, step, authorized, cache) -> dict:
        from .access_control import AccessTestingEngine

        kind = step.get("kind", "")
        if kind not in _ACCESS_KINDS:
            return {"status": "skipped",
                    "reason": f"unknown access-control kind '{kind}'"}
        if "access" not in cache:
            cache["access"] = AccessTestingEngine.for_program(
                self.db, self.program_id, self.cfg, transport=self.transport)
        engine = cache["access"]
        endpoint_id = self._endpoint_id_for(engine, plan.get("url") or "")
        if endpoint_id is None:
            return {"status": "skipped",
                    "reason": "endpoint not present in stored endpoints"}
        out = await engine.run_tests(kind, endpoint_ids=[endpoint_id],
                                     authorized=authorized)
        if out.get("status") == "skipped":
            return {"status": "skipped", "reason": out.get("reason", "")}
        status = "candidate" if (out.get("candidate") or 0) > 0 else "clear"
        return {"detail": {"status": status, "candidate": out.get("candidate"),
                           "negative": out.get("negative"),
                           "skipped_tests": out.get("skipped")}}

    async def _step_business(self, plan, step, authorized, cache) -> dict:
        from .business_logic import BusinessLogicEngine

        kind = step.get("kind", "")
        url = plan.get("url") or ""
        if "business" not in cache:
            cache["business"] = BusinessLogicEngine.for_program(
                self.db, self.program_id, self.cfg, transport=self.transport)
        engine = cache["business"]
        if kind == "run":
            scenario = next(
                (s for s in engine.build_tamper_scenarios(limit=50)
                 if any(_same_url((st or {}).get("url"), url)
                        for st in s.get("steps") or [])), None)
            if not scenario:
                return {"status": "skipped",
                        "reason": "no generated tamper scenario for this URL"}
            out = await engine.run(scenario, authorized=authorized)
        elif kind == "run_mass_assignment":
            method = (plan.get("method") or "PATCH").upper()
            if method not in _STATE_CHANGING:
                method = "PATCH"
            out = await engine.run_mass_assignment(url, authorized=authorized,
                                                   method=method)
        elif kind == "run_race":
            out = await engine.run_race(
                url, authorized=authorized,
                n=int(engine._conf("race_requests", 10)))
        else:
            return {"status": "skipped",
                    "reason": f"unknown business-logic kind '{kind}'"}
        if out.get("status") == "skipped":
            return {"status": "skipped", "reason": out.get("reason", "")}
        return {"detail": {"status": out.get("status"),
                           "candidate_id": out.get("candidate_id"),
                           "url": url}}

    async def _step_vuln_research(self, plan, step, authorized, record,
                                  cache) -> dict:
        from .vuln_research import VulnResearchEngine

        if step.get("kind") != "audit_discovered":
            return {"status": "skipped",
                    "reason": f"unknown vuln-research kind '{step.get('kind')}'"}
        if "vuln" not in cache:
            engine = VulnResearchEngine.for_program(self.db, self.program_id,
                                                    self.cfg)
            kwargs = {}
            if self.requester is not None:
                kwargs["requester"] = self.requester
            cache["vuln"] = engine.audit_discovered(
                classes=step.get("classes") or _default_classes(), **cast(dict[str, Any], kwargs))
        out = cache["vuln"]
        url = plan.get("url") or ""
        mine = [r for r in out.get("results") or []
                if _same_url(r.get("endpoint") or r.get("url")
                             or r.get("target"), url)]
        candidates = [r for r in mine if r.get("candidate_id")]
        return {"detail": {"status": "candidate" if candidates else "clear",
                           "audited": len(mine),
                           "candidates": len(candidates),
                           "discovered_total": out.get("discovered")}}

    def _endpoint_id_for(self, access_engine, url: str) -> int | None:
        target_path = urlsplit(url).path or url
        for ep in self.db.list_api_endpoints(self.program_id, limit=1000):
            try:
                ep_url = access_engine._endpoint_url(ep)
            except Exception:
                ep_url = ep.get("path") or ""
            if ep_url == url or ep.get("path") == url:
                return ep.get("id")
            if (urlsplit(ep_url).path or "") == target_path \
                    and (urlsplit(ep_url).netloc
                         == urlsplit(url).netloc or not urlsplit(ep_url).netloc):
                return ep.get("id")
        return None


def _same_url(left: str | None, right: str) -> bool:
    if not left or not right:
        return False
    if left == right:
        return True
    lp, rp = urlsplit(left), urlsplit(right)
    return (lp.scheme, lp.netloc, lp.path) == (rp.scheme, rp.netloc, rp.path) \
        and bool(lp.path)


def _default_classes():
    from .vuln_research import INJECTION_CLASSES

    return INJECTION_CLASSES


__all__ = ["PlannerExecutor"]
