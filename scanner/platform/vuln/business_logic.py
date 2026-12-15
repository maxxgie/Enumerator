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
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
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
        raw_nested = data.get("business_logic")
        nested = raw_nested if isinstance(raw_nested, dict) else {}
        if name in nested:
            return nested[name]
        raw_settings = data.get("settings")
        settings = raw_settings if isinstance(raw_settings, dict) else {}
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

    async def _identity(self, name: str | None):
        if not name:
            return None, {}, {}
        from ..auth.identity import IdentityPool

        pool = IdentityPool(self.db, self.program_id)
        ident = pool.get(name)
        if ident is None:
            return None, {}, {}
        await pool.ensure_session(ident)
        return ident, dict(ident.cookies), dict(ident.auth_headers())

    def _record_candidate(self, name: str, location: str, detail: str,
                          result: dict) -> dict:
        cid = self.db.record_vuln_candidate(
            self.program_id, "business_logic", location=location,
            rule=f"assertion_violated:{name}", confidence="medium",
            status="candidate")
        fid = self.db.create_finding_from_candidate(self.program_id, {
            "title": f"Business logic flaw: {name}",
            "severity": "medium", "service": "business_logic",
            "location": location, "asset_id": None, "description": detail,
        })
        ev_path = self._report_dir() / "evidence" / f"logic_{cid}.json"
        ev_path.parent.mkdir(parents=True, exist_ok=True)
        ev_path.write_text(json.dumps(result, indent=2, default=str),
                           encoding="utf-8")
        self.db.add_evidence(fid, ev_path.name, str(ev_path),
                             _sha(ev_path.read_text(encoding="utf-8")),
                             self.program_id)
        return {"candidate_id": cid, "finding_id": fid}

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
            return (isinstance(actual, (int, float))
                    and isinstance(expected, (int, float)) and actual < expected)
        if op in ("gt", ">"):
            return (isinstance(actual, (int, float))
                    and isinstance(expected, (int, float)) and actual > expected)
        return False

    async def run(self, scenario: dict, authorized: bool | None = None) -> dict:
        steps = scenario.get("steps") or []
        assertion = scenario.get("assertion") or {}
        tamper = scenario.get("tamper")
        readback = scenario.get("readback") or []
        if isinstance(readback, dict):
            readback = [readback]
        readback_assertion = scenario.get("readback_assertion") or assertion
        if authorized is None:
            authorized = bool(scenario.get("authorized"))
        if not steps or not assertion:
            return {"status": "skipped", "reason": "missing steps or assertion"}
        all_steps = list(steps) + list(readback)
        state_changing = any((s.get("method") or "GET").upper() in STATE_CHANGING for s in all_steps)
        if state_changing and not authorized:
            return {"status": "skipped",
                    "reason": "state-changing scenario requires explicit opt-in"}
        for s in all_steps:
            try:
                self._guard(str(s.get("url") or ""))
            except ScopeError as exc:
                return {"status": "needs_manual", "reason": str(exc)}
        _ident, id_cookies, id_headers = await self._identity(
            scenario.get("identity"))
        limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0), follow_redirects=False,
                transport=self.transport, verify=bool(self._conf("verify_ssl", True)),
                cookies=id_cookies or None,
                headers={"User-Agent": self._conf("user_agent", USER_AGENT),
                         **id_headers},
                limits=limits) as client:
            baseline, tampered = [], []
            for i, s in enumerate(steps):
                s["_index"] = i
                baseline.append(await self._request(client, s))
            baseline_readback = []
            for j, s in enumerate(readback):
                s["_index"] = 1000 + j
                baseline_readback.append(await self._request(client, s))
            if tamper:
                for i, s in enumerate(steps):
                    s["_index"] = i
                    tampered.append(await self._request(client, s, tamper=tamper))
            tampered_readback = []
            if tamper:
                for j, s in enumerate(readback):
                    s["_index"] = 1000 + j
                    tampered_readback.append(await self._request(client, s))
        # Oracle target: read-back response when defined, else final step.
        base_eval = (baseline_readback[-1] if baseline_readback
                     else (baseline[-1] if baseline else {}))
        tamp_eval = (tampered_readback[-1] if tampered_readback
                     else (tampered[-1] if tampered else {}))
        eval_assertion = readback_assertion if readback else assertion
        baseline_assert = self._apply_assertion(eval_assertion, base_eval)
        tampered_assert = self._apply_assertion(eval_assertion, tamp_eval)
        negative_ok = baseline_assert
        violated = bool(tamper) and not tampered_assert
        differential = bool(tamper) and self.normalizer.normalize(
            base_eval) != self.normalizer.normalize(tamp_eval)
        candidate = bool(violated and negative_ok and differential)
        result = {
            "scenario": scenario.get("name") or "scenario",
            "status": "candidate" if candidate else "clear",
            "state_changing": state_changing, "authorized": authorized,
            "baseline_assert": baseline_assert, "tampered_assert": tampered_assert,
            "negative_control": negative_ok, "differential": differential,
            "readback": bool(readback),
            "evidence": {"baseline": baseline, "tampered": tampered,
                         "baseline_readback": baseline_readback,
                         "tampered_readback": tampered_readback,
                         "assertion": assertion,
                         "readback_assertion": eval_assertion,
                         "tamper": tamper},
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

    # -- auto scenario builder ----------------------------------------------
    def build_tamper_scenarios(self, limit: int = 50) -> list[dict]:
        """Concrete price/quantity/coupon/step scenarios from discovered
        templates, with read-back assertions. Analyst reviews then runs."""
        out: list[dict] = []
        for tpl in self.discover_templates(limit=limit):
            name = (tpl.get("name") or "").lower()
            url = tpl.get("endpoint") or ""
            method = tpl.get("method") or "GET"
            if any(k in name for k in ("price", "amount", "total", "cost")):
                out.append({
                    "name": f"price-tamper:{name}",
                    "steps": [{"method": method, "url": url,
                               "params": {tpl["name"]: "10"}}],
                    "tamper": {"step": 0, "param": tpl["name"], "value": "0",
                               "in": "query"},
                    "assertion": {"field": tpl["name"], "op": "ne", "value": "0"},
                    "readback": [{"method": "GET", "url": url}],
                    "readback_assertion": {"field": tpl["name"], "op": "ne",
                                           "value": "0"},
                })
            elif any(k in name for k in ("quantity", "qty", "count")):
                out.append({
                    "name": f"negative-quantity:{name}",
                    "steps": [{"method": method, "url": url,
                               "params": {tpl["name"]: "1"}}],
                    "tamper": {"step": 0, "param": tpl["name"], "value": "-5",
                               "in": "query"},
                    "assertion": {"field": tpl["name"], "op": "gt", "value": 0},
                    "readback": [{"method": "GET", "url": url}],
                })
            elif any(k in name for k in ("coupon", "promo", "discount")):
                out.append({
                    "name": f"coupon-reuse:{name}",
                    "steps": [{"method": "POST", "url": url,
                               "body": {tpl["name"]: "__ENUMERATOR_CANARY__"}},
                              {"method": "POST", "url": url,
                               "body": {tpl["name"]: "__ENUMERATOR_CANARY__"}}],
                    "assertion": {"field": "applied_count", "op": "lt", "value": 2},
                    "readback": [{"method": "GET", "url": url}],
                    "note": "requires opt-in; adjust applied_count field to app",
                })
            elif any(k in name for k in ("step", "stage", "status", "state")):
                out.append({
                    "name": f"workflow-skip:{name}",
                    "steps": [{"method": method, "url": url,
                               "params": {tpl["name"]: "1"}}],
                    "tamper": {"step": 0, "param": tpl["name"], "value": "99",
                               "in": "query"},
                    "assertion": {"field": tpl["name"], "op": "lt", "value": 99},
                    "readback": [{"method": "GET", "url": url}],
                })
        return out

    # -- mass assignment ------------------------------------------------------
    PRIVILEGED_FIELDS = {"role": "admin", "is_admin": True, "admin": True,
                         "permissions": ["admin"], "is_superuser": True,
                         "balance": 999999, "credit": 999999,
                         "verified": True, "status": "admin"}

    async def run_mass_assignment(self, url: str, base_body: dict | None = None,
                                  identity_name: str | None = None,
                                  fields: dict | None = None,
                                  authorized: bool = False,
                                  method: str = "PATCH") -> dict:
        """Inject privileged fields, then read-back to prove persistence."""
        if not authorized:
            return {"status": "skipped", "reason": "explicit authorization required"}
        if not bool(self._conf("state_changing", False)):
            return {"status": "skipped",
                    "reason": "state-changing probes disabled (set business_logic.state_changing=true)"}
        self._guard(url)
        inject = dict(fields or self.PRIVILEGED_FIELDS)
        _ident, id_cookies, id_headers = await self._identity(identity_name)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0), follow_redirects=False,
                transport=self.transport, verify=bool(self._conf("verify_ssl", True)),
                cookies=id_cookies or None,
                headers={"User-Agent": self._conf("user_agent", USER_AGENT),
                         **id_headers}) as client:
            before = await client.get(url)
            body = {**(base_body or {}), **inject}
            resp = await client.request(method.upper(), url, json=body)
            after = await client.get(url)
        before_data = _json(before.text, {}) if before.status_code == 200 else {}
        after_data = _json(after.text, {}) if after.status_code == 200 else {}
        persisted = []
        if isinstance(after_data, dict):
            for field_name, value in inject.items():
                if after_data.get(field_name) == value and (
                        not isinstance(before_data, dict)
                        or before_data.get(field_name) != value):
                    persisted.append(field_name)
        result = {"status": "candidate" if persisted else "clear",
                  "persisted_fields": persisted,
                  "write_status": resp.status_code,
                  "evidence": {"before": _json(before.text, None),
                               "write_body": body,
                               "after": _json(after.text, None)}}
        if persisted:
            result.update(self._record_candidate(
                "mass-assignment", url,
                f"privileged fields persisted on read-back: {persisted}", result))
        return result

    # -- authenticated race ---------------------------------------------------
    async def run_race(self, url: str, payload: dict | None = None,
                       identity_name: str | None = None, n: int = 10,
                       authorized: bool = False,
                       readback: dict | None = None) -> dict:
        """Fire n concurrent identical state-changing requests as one
        identity; candidate when more than one succeeds (double-apply) and
        an optional read-back count confirms repeated application."""
        if not authorized:
            return {"status": "skipped", "reason": "explicit authorization required"}
        if not bool(self._conf("state_changing", False)):
            return {"status": "skipped",
                    "reason": "state-changing probes disabled (set business_logic.state_changing=true)"}
        self._guard(url)
        import asyncio as _asyncio

        _ident, id_cookies, id_headers = await self._identity(identity_name)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(15.0), follow_redirects=False,
                transport=self.transport, verify=bool(self._conf("verify_ssl", True)),
                cookies=id_cookies or None,
                headers={"User-Agent": self._conf("user_agent", USER_AGENT),
                         **id_headers},
                limits=httpx.Limits(max_connections=max(2, n),
                                    max_keepalive_connections=max(2, n))) as client:
            barrier = _asyncio.Barrier(n) if hasattr(_asyncio, "Barrier") else None
            starts: list[float] = []

            async def _one(i: int) -> int:
                if barrier is not None:
                    await barrier.wait()
                starts.append(time.perf_counter())
                try:
                    r = await client.post(url, json=payload or {})
                    return r.status_code
                except Exception:
                    return 0

            statuses = await _asyncio.gather(*[_one(i) for i in range(n)])
            burst_window_ms = ((max(starts) - min(starts)) * 1000.0
                               if len(starts) > 1 else 0.0)
            readback_count = None
            if readback:
                rb = await client.get(str(readback.get("url") or url))
                data = _json(rb.text, {})
                if isinstance(data, dict) and readback.get("field"):
                    readback_count = data.get(str(readback["field"]))
        successes = sum(1 for s in statuses if s in range(200, 400))
        repeated = bool(readback_count is not None and isinstance(
            readback_count, (int, float)) and readback_count > 1)
        result = {"status": "candidate" if (successes > 1 and (repeated or not readback))
                  else "clear",
                  "successes": successes, "statuses": list(statuses),
                  "readback_count": readback_count,
                   "evidence": {"url": url, "payload": payload, "n": n,
                                "identity": identity_name,
                                "burst_window_ms": round(burst_window_ms, 3),
                                "synchronized": barrier is not None}}
        if result["status"] == "candidate":
            result.update(self._record_candidate(
                "race-condition", url,
                f"{successes}/{n} concurrent submissions succeeded "
                f"(readback_count={readback_count})", result))
        return result