from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.scope import ProgramScope, ScopeError
from .api_testing import (ID_PARAM_RE, PATH_ID_RE, _body_json, _redact_headers,
                          _redact_text, _response_diff)
from .security import EgressGuard

ACCESS_KINDS = {"horizontal", "vertical", "idor", "bola"}
DESTRUCTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_STATUSES = range(200, 400)
DENIED_STATUSES = {401, 403}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


def _status_allowed(status: int) -> bool:
    return status in ALLOWED_STATUSES


def _status_denied(status: int) -> bool:
    return status in DENIED_STATUSES


def _permission(status: int) -> tuple[bool, str]:
    if _status_allowed(status):
        return True, "allowed"
    if _status_denied(status):
        return False, "denied"
    return False, "unknown"


@dataclass
class AccessTestingEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> "AccessTestingEngine":
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _access_cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("access") if isinstance(data.get("access"), dict) else {}
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        return {"access": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._access_cfg()
        if name in cfg["access"]:
            return cfg["access"][name]
        flat = f"access_{name}"
        if flat in cfg["root"]:
            return cfg["root"][flat]
        if flat in cfg["settings"]:
            return cfg["settings"][flat]
        return default

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _guard(self, url: str) -> str:
        host = (urlsplit(url).hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid access target: {url}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope access target: {host}")
        return host

    def _egress_ok(self, host: str) -> bool:
        guard = EgressGuard(bool(self._conf("egress_guard", True)),
                            bool(self._conf("allow_private", False)))
        return bool(guard.check(host).get("ok", True))

    def _endpoint_url(self, endpoint: dict) -> str:
        path = str(endpoint.get("path") or "")
        if path.startswith(("http://", "https://")):
            return path
        base = ""
        spec_id = endpoint.get("spec_id")
        if spec_id:
            spec = self.db.get_api_spec(self.program_id, int(spec_id))
            if spec and spec.get("source", "").startswith(("http://", "https://")):
                base = spec["source"]
        if not base:
            targets = self.db.list_targets(self.program_id, "domain", limit=1)
            if targets:
                base = f"https://{targets[0]['value']}"
        if not base:
            raise ScopeError(f"cannot resolve access base URL for {path!r}")
        return urljoin(base.rstrip("/") + "/", path.lstrip("/"))

    def _materialize_url(self, url: str, endpoint: dict,
                         object_id: str | None = None) -> str:
        parts = urlsplit(url)
        path = re.sub(r"\{[^{}]+\}", object_id or "1", parts.path)
        query = parse_qsl(parts.query, keep_blank_values=True)
        names = {str(p.get("name", "")).lower() for p in endpoint.get("params") or []
                 if isinstance(p, dict)}
        id_names = {name for name in names if ID_PARAM_RE.search(name or "")}
        if object_id and id_names:
            replaced = False
            for index, (key, _) in enumerate(query):
                if key.lower() in id_names:
                    query[index] = (key, object_id)
                    replaced = True
            if not replaced:
                query.append(("id", object_id))
        elif id_names and not any(key.lower() in id_names for key, _ in query):
            query.append(("id", "1"))
        return urlunsplit((parts.scheme, parts.netloc, path,
                           urlencode(query, doseq=True), parts.fragment))

    def _object_param(self, endpoint: dict) -> str:
        for param in endpoint.get("params") or []:
            if not isinstance(param, dict):
                continue
            name = str(param.get("name") or "")
            if ID_PARAM_RE.search(name):
                return name
        match = PATH_ID_RE.search(str(endpoint.get("path") or ""))
        return match.group(0).strip("/") if match else ""

    def add_profile(self, name: str, role: str, user_ref: str,
                    cookies=None, storage_state=None,
                    scopes: list | None = None) -> dict:
        from ..core.crypto_store import encrypt_text
        cookies_text = cookies if isinstance(cookies, str) else json.dumps(
            cookies or {})
        state_text = storage_state if isinstance(storage_state, str) else json.dumps(
            storage_state or {})
        if cookies_text:
            _json(cookies_text, None)
        if state_text:
            _json(state_text, None)
        profile_id = self.db.add_auth_profile(
            self.program_id, name, role, user_ref,
            encrypt_text(cookies_text) if cookies_text else "",
            encrypt_text(state_text) if state_text else "",
            scopes=scopes or [])
        self.db.add_history(self.program_id, "access_profile_added", "cli",
                            {"profile_id": profile_id, "name": name,
                             "role": role})
        self._audit().write("access_profile_added", program_id=self.program_id,
                            profile_id=profile_id, name=name, role=role)
        row = self.db.get_auth_profile(self.program_id, profile_id)
        return {"id": row["id"], "name": row["name"], "role": row["role"],
                "user_ref": row["user_ref"], "scopes": row["scopes"],
                "has_cookies": bool(row["cookies_encrypted"]),
                "has_storage_state": bool(row["storage_state_encrypted"])}

    def _load_profile(self, profile: dict) -> tuple[dict, dict | None]:
        from cryptography.fernet import Fernet
        from ..core.crypto_store import load_key
        key = load_key()
        cookies = {}
        if profile.get("cookies_encrypted"):
            cookies = json.loads(Fernet(key).decrypt(
                profile["cookies_encrypted"].encode()).decode())
        storage_state = None
        if profile.get("storage_state_encrypted"):
            storage_state = json.loads(Fernet(key).decrypt(
                profile["storage_state_encrypted"].encode()).decode())
        if not cookies and isinstance(storage_state, dict):
            cookies = storage_state.get("cookies") or {}
        return cookies, storage_state

    async def _request(self, client: httpx.AsyncClient, method: str, url: str,
                       profile: dict, object_id: str | None = None) -> dict:
        method = method.upper()
        started = _now()
        clock = time.monotonic()
        if method in DESTRUCTIVE_METHODS:
            return {"request": {"method": method, "url": _redact_text(url),
                                "profile": profile.get("name", ""),
                                "role": profile.get("role", ""),
                                "object_id": object_id or ""},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": "destructive method blocked",
                    "started_at": started, "elapsed_ms": 0}
        try:
            host = self._guard(url)
        except ScopeError as exc:
            return {"request": {"method": method, "url": _redact_text(url),
                                "profile": profile.get("name", ""),
                                "role": profile.get("role", ""),
                                "object_id": object_id or ""},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": str(exc),
                    "started_at": started, "elapsed_ms": 0}
        if not self._egress_ok(host):
            return {"request": {"method": method, "url": _redact_text(url),
                                "profile": profile.get("name", ""),
                                "role": profile.get("role", ""),
                                "object_id": object_id or ""},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": f"egress guard blocked {host}",
                    "started_at": started, "elapsed_ms": 0}
        cookies, _ = self._load_profile(profile)
        try:
            client.cookies.clear()
            client.cookies.update(cookies)
            response = await client.request(method, url)
        except Exception as exc:  # noqa: BLE001
            return {"request": {"method": method, "url": _redact_text(url),
                                "profile": profile.get("name", ""),
                                "role": profile.get("role", ""),
                                "object_id": object_id or ""},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": str(exc),
                    "started_at": started,
                    "elapsed_ms": int((time.monotonic() - clock) * 1000)}
        body = response.text[:int(self._conf("max_body", 65536))]
        return {
            "request": {"method": method,
                        "url": _redact_text(str(response.request.url)),
                        "profile": profile.get("name", ""),
                        "role": profile.get("role", ""),
                        "object_id": object_id or ""},
            "response": {"status": int(response.status_code),
                         "headers": _redact_headers(dict(response.headers)),
                         "body": _redact_text(body),
                         "body_sha256": _sha(body),
                         "body_size": len(body)},
            "final_url": _redact_text(str(response.url)),
            "error": "",
            "started_at": started,
            "elapsed_ms": int((time.monotonic() - clock) * 1000),
        }

    def _record(self, endpoint: dict, kind: str, status: str,
                evidence: dict) -> dict:
        evidence = dict(evidence)
        evidence.setdefault("program_id", self.program_id)
        evidence.setdefault("endpoint_id", endpoint.get("id"))
        evidence.setdefault("method", endpoint.get("method"))
        evidence.setdefault("path", endpoint.get("path"))
        evidence.setdefault("kind", kind)
        evidence.setdefault("timestamp", _now())
        test_id = self.db.record_access_test(
            self.program_id, int(endpoint["id"]), kind, status, evidence)
        return {"id": test_id, "endpoint_id": endpoint["id"], "kind": kind,
                "status": status, "evidence": evidence}

    def _matrix(self, pairs: list[dict]) -> list[dict]:
        rows = []
        for pair in pairs:
            response = pair.get("response") or {}
            status = int(response.get("status") or 0)
            allowed, state = _permission(status)
            rows.append({"profile": pair.get("request", {}).get("profile", ""),
                         "role": pair.get("request", {}).get("role", ""),
                         "method": pair.get("request", {}).get("method", ""),
                         "status": status, "allowed": allowed,
                         "permission": state,
                         "body_sha256": response.get("body_sha256", "")})
        return rows

    def _candidate(self, pairs: list[dict], kind: str) -> tuple[bool, str]:
        if len(pairs) < 2:
            return False, "two authorized profiles are required"
        diff = _response_diff(pairs[0], pairs[1])
        material = (diff["body_changed"] or diff["fields_added"]
                    or diff["fields_removed"] or diff["fields_changed"])
        left = int((pairs[0].get("response") or {}).get("status") or 0)
        right = int((pairs[1].get("response") or {}).get("status") or 0)
        allowed_left, allowed_right = _status_allowed(left), _status_allowed(right)
        denied_left, denied_right = _status_denied(left), _status_denied(right)
        if not material:
            return False, "no differential body evidence"
        if kind in ("horizontal", "idor", "bola"):
            if allowed_left and allowed_right:
                return True, "two authorized sessions returned different object data"
            if allowed_left != allowed_right and (denied_left or denied_right):
                return True, "one authorized session was denied while the other succeeded"
            return False, "no cross-profile object data difference or access enforced"
        if kind == "vertical":
            if allowed_left and denied_right:
                return True, "high-role profile succeeded while low-role profile was denied"
            if allowed_right and denied_left:
                return True, "high-role profile succeeded while low-role profile was denied"
            return False, "no vertical privilege difference with differential evidence"
        return False, "no access-control difference"

    async def _run_pair(self, client: httpx.AsyncClient, endpoint: dict,
                        profiles: list[dict], kind: str) -> dict:
        object_param = self._object_param(endpoint)
        if not object_param and kind in ("idor", "bola"):
            return self._record(endpoint, kind, "negative", {
                "reason": "no object identifier parameter detected",
                "object_param": ""})
        if len(profiles) < 2:
            return self._record(endpoint, kind, "skipped", {
                "reason": "two authorized profiles are required",
                "profiles": [p.get("name") for p in profiles]})
        base = self._endpoint_url(endpoint)
        pairs = []
        substitutions = []
        for index, profile in enumerate(profiles[:2]):
            object_id = None
            if kind in ("idor", "bola"):
                object_id = str(index + 1)
            elif object_param:
                object_id = "1"
            url = self._materialize_url(base, endpoint, object_id)
            pair = await self._request(client, str(endpoint.get("method") or "GET"),
                                       url, profile, object_id)
            pairs.append(pair)
            substitutions.append({"profile": profile.get("name"),
                                  "role": profile.get("role"),
                                  "object_id": object_id or "",
                                  "url": _redact_text(url)})
        candidate, reason = self._candidate(pairs, kind)
        matrix = self._matrix(pairs)
        return self._record(endpoint, kind, "candidate" if candidate else "negative", {
            "profiles": [{"name": p.get("name"), "role": p.get("role")}
                         for p in profiles[:2]],
            "object_param": object_param,
            "substitutions": substitutions,
            "request_response": pairs,
            "diff": _response_diff(pairs[0], pairs[1]),
            "matrix": matrix,
            "reason": reason})

    async def run_tests(self, kind: str, endpoint_ids: list[int] | None = None,
                        limit: int = 100, authorized: bool = False,
                        profile_names: list[str] | None = None) -> dict:
        kind = kind.lower()
        if kind not in ACCESS_KINDS:
            raise ValueError(f"unknown access test kind: {kind}")
        if not authorized:
            return {"kind": kind, "status": "skipped",
                    "reason": "explicit authorization is required",
                    "tests": []}
        names = profile_names or []
        profiles = []
        for name in names:
            profile = self.db.get_auth_profile_by_name(self.program_id, name)
            if profile is None:
                raise ValueError(f"unknown access profile: {name}")
            profiles.append(profile)
        if not profiles:
            profiles = self.db.list_auth_profiles(self.program_id)
        profiles = [self.db.get_auth_profile(self.program_id, int(p["id"]))
                    for p in profiles]
        if self._conf("require_two_profiles", True) and len(profiles) < 2:
            return {"kind": kind, "status": "skipped",
                    "reason": "two authorized profiles are required",
                    "profiles": [p.get("name") for p in profiles],
                    "tests": []}
        endpoints = self.db.list_api_endpoints(self.program_id, limit=5000)
        if endpoint_ids:
            wanted = {int(i) for i in endpoint_ids}
            endpoints = [e for e in endpoints if int(e["id"]) in wanted]
        endpoints = endpoints[:max(1, limit)]
        results: list[dict] = []
        limits = httpx.Limits(max_connections=10, max_keepalive_connections=10)
        async with httpx.AsyncClient(
                timeout=float(self._conf("request_timeout", 15.0)),
                follow_redirects=False, transport=self.transport,
                verify=bool(self._conf("verify_ssl", True)),
                headers={"User-Agent": self._conf(
                    "user_agent", "takeover-scanner/0.5")},
                limits=limits) as client:
            for endpoint in endpoints:
                method = str(endpoint.get("method") or "GET").upper()
                if method in DESTRUCTIVE_METHODS:
                    results.append(self._record(
                        endpoint, kind, "blocked", {
                            "reason": "destructive method blocked",
                            "method": method}))
                    continue
                result = await self._run_pair(client, endpoint, profiles, kind)
                results.append(result)
                for row in result["evidence"].get("matrix") or []:
                    self.db.upsert_permission_map(
                        self.program_id, int(endpoint["id"]),
                        str(row.get("role") or "user"), str(row.get("method") or method),
                        bool(row.get("allowed")), str(row.get("permission") or "unknown"),
                        {"status": row.get("status"),
                         "body_sha256": row.get("body_sha256", "")})
                if float(self._conf("request_delay", 0.05)):
                    await asyncio.sleep(float(self._conf("request_delay", 0.05)))
        self.db.add_history(self.program_id, "access_tests_run", "cli",
                            {"kind": kind, "endpoints": len(results),
                             "authorized": True})
        self._audit().write("access_tests_run", program_id=self.program_id,
                            kind=kind, endpoints=len(results), authorized=True)
        return {"kind": kind, "status": "ok", "tests": results,
                "candidate": sum(1 for r in results
                                 if r.get("status") == "candidate"),
                "negative": sum(1 for r in results
                                if r.get("status") == "negative"),
                "skipped": sum(1 for r in results
                               if r.get("status") in ("skipped", "blocked"))}

    def rebuild_permission_map(self) -> dict:
        removed = self.db.clear_permission_map(self.program_id)
        tests = self.db.list_access_tests(self.program_id, limit=5000)
        rows = 0
        for test in tests:
            endpoint_id = int(test.get("endpoint_id") or 0)
            if not endpoint_id:
                continue
            for row in (test.get("evidence") or {}).get("matrix") or []:
                self.db.upsert_permission_map(
                    self.program_id, endpoint_id,
                    str(row.get("role") or "user"),
                    str(row.get("method") or "GET"),
                    bool(row.get("allowed")),
                    str(row.get("permission") or "unknown"),
                    {"status": row.get("status"),
                     "body_sha256": row.get("body_sha256", "")})
                rows += 1
        return {"removed": removed, "rows": rows,
                "map": self.db.list_permission_map(self.program_id)}