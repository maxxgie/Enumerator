"""SPEC 26 — SSRF Detection and Validation.

The research engine only proves *reflection* of an SSRF marker. This engine
adds server-side validation: it substitutes a URL-valued parameter with a
unique canary, replays the request under scope/egress guards, and confirms the
vulnerability only when the canary is fetched out-of-band (callback) while a
benign negative control stays clean. No internal target is ever contacted; the
canary host is operator-supplied and defaults to an unroutable `.invalid` name.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..infra import EgressGuard
from ..vuln.vuln_lifecycle import META_HOSTS, CandidateDiscovery

URL_PARAM_RE = (
    "url", "uri", "link", "src", "source", "dest", "destination", "redirect",
    "next", "continue", "return", "returnurl", "image", "img", "file", "path",
    "feed", "host", "port", "domain", "callback", "webhook", "proxy", "fetch",
    "load", "read", "open", "page", "site", "server", "target", "u",
)
BENIGN_VALUES = ("", "1", "true", "test", "index.html", "/")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


@dataclass
class SSRFEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> SSRFEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _conf(self, name: str, default):
        data = self.cfg or {}
        ssrf = data.get("ssrf")
        nested = ssrf if isinstance(ssrf, dict) else {}
        if name in nested:
            return nested[name]
        settings = data.get("settings")
        settings_nested = settings if isinstance(settings, dict) else {}
        return settings_nested.get(name, default)

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid SSRF target: {url}")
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

    # -- discovery ---------------------------------------------------------
    def discover(self, limit: int = 100) -> list[dict]:
        """Endpoints carrying a URL-valued parameter (candidate SSRF sinks)."""
        out: list[dict] = []
        seen: set[tuple] = set()
        discovery = CandidateDiscovery(self.db, self.program_id)
        for cand in discovery.iter_parameters(limit=limit * 3):
            name = (cand.name or "").lower()
            if name not in URL_PARAM_RE and not any(k in name for k in URL_PARAM_RE):
                continue
            key = (cand.endpoint, cand.method, cand.name)
            if key in seen:
                continue
            seen.add(key)
            out.append({"name": cand.name, "location": cand.location,
                        "method": cand.method, "endpoint": cand.endpoint})
            if len(out) >= limit:
                break
        return out

    # -- replay ------------------------------------------------------------
    async def _replay(self, client: httpx.AsyncClient, target: dict,
                      value: str) -> dict:
        method = (target.get("method") or "GET").upper()
        url = str(target.get("location") or target.get("endpoint") or "")
        param = target.get("name") or target.get("param") or "url"
        params = dict(target.get("params") or {})
        body = target.get("body")
        headers = dict(target.get("headers") or {})
        if isinstance(body, dict):
            body = {**body, param: value}
        else:
            params[param] = value
        try:
            resp = await client.request(
                method, url, params=params or None,
                json=body if isinstance(body, dict) else None,
                content=None if isinstance(body, dict) else body,
                headers=headers)
        except Exception as exc:
            return {"error": str(exc)}
        return {"status": resp.status_code, "body": resp.text[:4096],
                "headers": dict(resp.headers)}

    async def validate(self, target: dict, *, requester=None,
                       callback=None) -> dict:
        """Confirm SSRF via canary callback with a benign negative control."""
        location = str(target.get("location") or target.get("endpoint") or "")
        try:
            self._guard(location)
        except ScopeError as exc:
            return {"status": "needs_manual", "reason": str(exc)}
        marker = str(target.get("marker") or _sha(location)[:12])
        canary = f"{str(self._conf('ssrf_canary', 'http://takeover.invalid')).rstrip('/')}/{marker}"
        limits = httpx.Limits(max_connections=4, max_keepalive_connections=4)
        async with httpx.AsyncClient(
                timeout=httpx.Timeout(10.0), follow_redirects=False,
                transport=self.transport,
                verify=bool(self._conf("verify_ssl", True)),
                headers={"User-Agent": self._conf("user_agent", USER_AGENT)},
                limits=limits) as client:
            baseline = await (requester or self._replay)(client, target,
                                                         BENIGN_VALUES[0])
            tampered = await (requester or self._replay)(client, target, canary)
            control = await (requester or self._replay)(client, target,
                                                        BENIGN_VALUES[1])
        hit = bool(callback and await callback(canary))
        control_canary = f"{canary}-control"
        control_hit = bool(callback and await callback(control_canary))
        differential = baseline != tampered
        confirmed = hit and not control_hit
        result = {
            "location": location, "param": target.get("name"),
            "canary": canary, "callback_hit": hit,
            "control_hit": control_hit, "differential": differential,
            "status": "confirmed" if confirmed else "clear",
            "evidence": {"baseline": baseline, "tampered": tampered,
                         "control": control},
        }
        if confirmed:
            cid = self.db.record_vuln_candidate(
                self.program_id, "ssrf", location=location,
                rule="canary_callback", confidence="high", status="candidate")
            fid = self.db.create_finding_from_candidate(self.program_id, {
                "title": f"SSRF confirmed: {location}",
                "severity": "high", "service": "ssrf",
                "location": location, "asset_id": None,
                "description": f"canary {canary} fetched out-of-band",
            })
            ev_path = self._report_dir() / "evidence" / f"ssrf_{cid}_{marker}.json"
            ev_path.parent.mkdir(parents=True, exist_ok=True)
            ev_path.write_text(json.dumps(result, indent=2, default=str),
                               encoding="utf-8")
            self.db.add_evidence(fid, ev_path.name, str(ev_path),
                                 _sha(ev_path.read_text(encoding="utf-8")),
                                 self.program_id)
            result["candidate_id"] = cid
            result["finding_id"] = fid
        with __import__("contextlib").suppress(Exception):
            AuditLog(self._report_dir() / "audit.jsonl").write(
                "ssrf_validate", program_id=self.program_id,
                location=location, status=result["status"])
        return result


__all__ = ["SSRFEngine"]