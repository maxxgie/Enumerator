"""SPEC 38 — Business Logic Testing (Human-Assisted).

Models multi-step application behaviours (price/quantity tampering, coupon
abuse, workflow step skipping, limit bypass) as controlled, evidence-backed
scenarios. The analyst defines the scenario and the expected-vs-actual
assertion; the engine supplies replay, differential evidence, negative control
and finding generation. State-changing scenarios require explicit opt-in.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..infra import EgressGuard
from ..vuln.vuln_lifecycle import (
    META_HOSTS,
    CandidateDiscovery,
    FindingCorrelation,
    ResponseNormalizer,
)

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
LOGIC_PARAM_RE = re.compile(
    r"(price|amount|total|quantity|qty|count|limit|coupon|discount|"
    r"balance|credit|rate|fee|tax|shipping|step|status)",
    re.IGNORECASE,
)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


@dataclass
class BusinessLogicEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None
    normalizer: ResponseNormalizer = field(default_factory=ResponseNormalizer)

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> BusinessLogicEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _conf(self, name: str, default):
        data = self.cfg or {}
        nested = data.get("business_logic") if isinstance(data.get("business_logic"), dict) else {}
        if name in nested:
            return nested[name]
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        return settings.get(name, default)

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid business-logic target: {url}")
        if host in META_HOSTS:
            raise ScopeError(f"metadata host blocked: {host}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out of scope: {host}")
        guard = EgressGuard(bool(self._conf("egress_guard", True)),
                            bool(self._conf("allow_private", False)))
        if not guard.check(host).get("ok", True):
            raise ScopeError(f"egress blocked: {host}")
        return host

    def _report_dir(self) -> Path:
        try:
            return Path(str(self._conf("report_dir", "reports")))
        except Exception:
            return Path("reports")

    # -- candidate discovery ----------------------------------------------
    def discover_templates(self, limit: int = 100) -> list[dict]:
        """Surface endpoints with logic-relevant params as scenario templates."""
        out: list[dict] = []
        discovery = CandidateDiscovery(self.db, self.program_id)
        for cand in discovery.iter_parameters(limit=limit * 3):
            if not LOGIC_PARAM_RE.search(cand.name or ""):
                continue
            out.append({
                "name": cand.name, "location": cand.location,
                "method": cand.method, "endpoint": cand.endpoint,
                "template": "numeric_tamper",
            })
            if len(out) >= limit:
                break
        return out

    # -- replay ------------------------------------------------------------
    async def _request(self, client: httpx.AsyncClient, step: dict,
                       tamper: dict | None = None) -> dict:
        method = (step.get("method") or "GET").upper()
        url = str(step.get("url") or "")
        params = dict(step.get("params") or {})
        body = step.get("body")
        headers = dict(step.get("headers") or {})
        if tamper and tamper.get("step") == step.get("_index"):
            if tamper.get("in") == "body" and isinstance(body, dict):
                body = {**body, tamper["param"]: tamper["value"]}
            else:
                params[tamper["param"]] = tamper["value"]
        try:
            resp = await client.request(method, url, params=params or None,
                                        json=body if isinstance(body, dict) else None,
                                        content=None if isinstance(body, dict) else body,
                                        headers=headers)
        except Exception as exc:
            return {"step": step.get("_index"), "error": str(exc)}
        text = resp.text[:8192]
        return {"step": step.get("_index"), "status": resp.status_code,
                "headers": dict(resp.headers), "body": text}

    @staticmethod
    def _apply_assertion(assertion: dict, response: dict) -> bool:
        """Return True if the assertion holds (expected behaviour)."""
        data = _json(response.get("body", ""), None)
        field = assertion.get("field")
        actual = data.get(field) if isinstance(data, dict) else None
        op = (assertion.get("op") or "eq").lower()
        expected = assertion.get("value")
        if op in ("eq", "=="):
            return actual == expected
        if op in ("ne", "!="):
            return actual != expected
        if op in ("lt", "<"):
            return isinstance(actual, (int, float)) and actual < expected
        if op in ("gt", ">"):
            return isinstance(actual, (int, float)) and actual > expected
        return False

    async def run(self, scenario: dict, authorized: bool | None = None) -> dict:
        steps = scenario.get("steps") or []
        assertion = scenario.get("assertion") or {}
        tamper = scenario.get("tamper")
        if authorized is None:
            authorized = bool(scenario.get("authorized"))
        if not steps or not assertion:
            return {"status": "skipped", "reason": "missing steps or assertion"}
        state_changing = any((s.get("method") or "GET").upper() in STATE_CHANGING for s in steps)
        if state_changing and not authorized:
            return {"status": "skipped",
                    "reason": "state-changing scenario requires explicit opt-in"}
        for s in steps:
            try:
                self._guard(str(s.get("url") or ""))
            except ScopeError as exc:
                return {"status": "needs_manual", "reason": str(exc)}
        limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0), follow_redirects=False,
                transport=self.transport, verify=bool(self._conf("verify_ssl", True)),
                headers={"User-Agent": self._conf("user_agent", "takeover-scanner/0.5")},
                limits=limits) as client:
            baseline, tampered = [], []
            for i, s in enumerate(steps):
                s["_index"] = i
                baseline.append(await self._request(client, s))
            if tamper:
                for i, s in enumerate(steps):
                    s["_index"] = i
                    tampered.append(await self._request(client, s, tamper=tamper))
        baseline_assert = self._apply_assertion(assertion, baseline[-1]) if baseline else False
        tampered_assert = self._apply_assertion(assertion, tampered[-1]) if tampered else False
        negative_ok = baseline_assert
        violated = tampered and not tampered_assert
        differential = bool(tampered) and self.normalizer.normalize(
            baseline[-1]) != self.normalizer.normalize(tampered[-1])
        candidate = bool(violated and negative_ok and differential)
        result = {
            "scenario": scenario.get("name") or "scenario",
            "status": "candidate" if candidate else "clear",
            "state_changing": state_changing, "authorized": authorized,
            "baseline_assert": baseline_assert, "tampered_assert": tampered_assert,
            "negative_control": negative_ok, "differential": differential,
            "evidence": {"baseline": baseline, "tampered": tampered,
                         "assertion": assertion, "tamper": tamper},
        }
        if candidate:
            key = FindingCorrelation.candidate_key(
                self.program_id, "business_logic",
                str(steps[-1].get("url") or ""), tamper.get("param") if tamper else None,
                (tamper or {}).get("method") or steps[-1].get("method") or "GET")
            cid = self.db.record_vuln_candidate(
                self.program_id, "business_logic",
                location=str(steps[-1].get("url") or ""),
                rule=f"assertion_violated:{assertion.get('field')}",
                confidence="medium", status="candidate")
            fid = self.db.create_finding_from_candidate(self.program_id, {
                "title": f"Business logic flaw: {result['scenario']}",
                "severity": "medium", "service": "business_logic",
                "location": str(steps[-1].get("url") or ""), "asset_id": None,
                "description": f"assertion {assertion} violated under tamper",
            })
            ev_path = self._report_dir() / "evidence" / f"logic_{cid}_{key[:12]}.json"
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            ev_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
            self.db.add_evidence(fid, ev_path.name, str(ev_path),
                                 _sha(ev_path.read_text(encoding="utf-8")), self.program_id)
            result["candidate_id"] = cid
            result["finding_id"] = fid
        with __import__("contextlib").suppress(Exception):
            AuditLog(self._report_dir() / "audit.jsonl").write(
                "business_logic_run", program_id=self.program_id,
                scenario=result["scenario"], status=result["status"])
        return result