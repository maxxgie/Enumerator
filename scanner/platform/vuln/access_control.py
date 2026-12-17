from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..infra import EgressGuard
from ..vuln.api_testing import (
    ID_PARAM_RE,
    PATH_ID_RE,
    _redact_headers,
    _redact_text,
    _response_diff,
)
from ..vuln.vuln_lifecycle import (
    Candidate,
    CandidateDiscovery,
    FindingCorrelation,
    RequestMaterializer,
    ResponseNormalizer,
)

ACCESS_KINDS = {"horizontal", "vertical", "idor", "bola"}
DESTRUCTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_STATUSES = range(200, 400)
DENIED_STATUSES = {401, 403}

ROLE_RANK = {"superadmin": 100, "super_admin": 100, "admin": 90,
             "administrator": 90, "manager": 70, "staff": 50,
             "support": 40, "user": 20, "customer": 10, "guest": 0,
             "anonymous": 0, "anon": 0}
ADMIN_PATH_RE = re.compile(
    r"(?i)(admin|manage|moderation|config|settings|users?|accounts?|"
    r"audit|impersonate|privilege|permission|role|billing|delete)")


def _role_rank(role: str) -> int:
    return ROLE_RANK.get(str(role or "").strip().lower(), 20)


def _harvest_ids(body: str, limit: int = 10) -> list[str]:
    """Extract object ids (id/_id/uuid/*_id values) from a JSON body."""
    data = _json(body, None)
    found: list[str] = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                lk = str(key).lower()
                if lk in ("id", "_id", "uuid") or lk.endswith("_id"):
                    if value not in (None, "") and not isinstance(value, (dict, list)):
                        found.append(str(value))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    seen: list[str] = []
    for value in found:
        if value not in seen:
            seen.append(value)
        if len(seen) >= limit:
            break
    return seen


def _now() -> str:
    return datetime.now(UTC).isoformat()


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


OWNER_KEYS = ("owner", "owner_id", "ownerid", "user_id", "userid",
              "account_id", "accountid", "created_by", "createdby",
              "author_id", "authorid")


def _owner_id(body: str) -> str:
    """Best-effort object-owner identifier from a JSON response body."""
    data = _json(body, None)
    if not isinstance(data, (dict, list)):
        return ""

    def search(node) -> str:
        if isinstance(node, dict):
            for key in OWNER_KEYS:
                if key in node and node[key] not in (None, ""):
                    return str(node[key])
            for value in node.values():
                found = search(value)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = search(item)
                if found:
                    return found
        return ""

    return search(data)


@dataclass
class AccessTestingEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None
    materializer: RequestMaterializer = field(default_factory=RequestMaterializer)
    normalizer: ResponseNormalizer = field(default_factory=ResponseNormalizer)

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> AccessTestingEngine:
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
        if "graphql" in str(endpoint.get("path") or "").lower():
            return "id"
        for param in endpoint.get("params") or []:
            if not isinstance(param, dict):
                continue
            name = str(param.get("name") or "")
            if ID_PARAM_RE.search(name):
                return name
        match = PATH_ID_RE.search(str(endpoint.get("path") or ""))
        return match.group(0).strip("/") if match else ""

    def _param_location(self, endpoint: dict, param: str) -> str:
        for p in endpoint.get("params") or []:
            if isinstance(p, dict) and str(p.get("name") or "") == param:
                return str(p.get("location") or "query").lower()
        return "query"

    def _materialize(self, base: str, endpoint: dict, method: str,
                     object_id: str | None) -> dict:
        """Materialize a request for the object param across any input location."""
        if "graphql" in (base or "").lower():
            query = endpoint.get("query") or (
                "query($id:ID!){node(id:$id){id}}")
            return {"method": "POST", "url": base,
                    "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({"query": query,
                                        "variables": {"id": object_id or "1"}})}
        param = self._object_param(endpoint)
        location = self._param_location(endpoint, param) if param else "query"
        candidate = Candidate(name=param or "id", location=location,
                              endpoint=base, method=method)
        return self.materializer.materialize(
            candidate, object_id or "1", base_url="")

    def _normalize_pair(self, pairs: list[dict]) -> list[dict]:
        for pair in pairs:
            response = pair.get("response") or {}
            pair["response_normalized"] = self.normalizer.normalize(response)
        return pairs

    def _max_profiles(self) -> int:
        return max(2, int(self._conf("max_profiles", 2)))

    def _state_changing(self) -> bool:
        return bool(self._conf("state_changing", False))

    def add_profile(self, name: str, role: str, user_ref: str,
                    cookies=None, storage_state=None,
                    scopes: list | None = None) -> dict:
        from ...core.crypto_store import encrypt_text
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
        if row is None:
            return {"id": "", "name": name, "role": role,
                    "user_ref": "", "scopes": [],
                    "has_cookies": False, "has_storage_state": False}
        return {"id": row["id"], "name": row["name"], "role": row["role"],
                "user_ref": row["user_ref"], "scopes": row["scopes"],
                "has_cookies": bool(row["cookies_encrypted"]),
                "has_storage_state": bool(row["storage_state_encrypted"])}

    def _load_profile(self, profile: dict) -> tuple[dict, dict | None, dict]:
        # Pool-resolved profiles carry already-decrypted material.
        if "_cookies" in profile or "_headers" in profile:
            return (dict(profile.get("_cookies") or {}),
                    profile.get("_storage_state"),
                    dict(profile.get("_headers") or {}))
        if profile.get("cookies") is not None and not profile.get("cookies_encrypted"):
            return (dict(profile.get("cookies") or {}), None,
                    dict(profile.get("headers") or {}))
        from cryptography.fernet import Fernet

        from ...core.crypto_store import load_key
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
        headers: dict = {}
        if isinstance(storage_state, dict):
            headers.update({str(k): str(v) for k, v in
                            (storage_state.get("headers") or {}).items()})
        if profile.get("authorization"):
            headers.setdefault("Authorization", str(profile["authorization"]))
        return cookies, storage_state, headers

    async def _request(self, client: httpx.AsyncClient, method: str, url: str,
                       profile: dict, object_id: str | None = None,
                       headers: dict | None = None,
                       body: str | None = None) -> dict:
        method = method.upper()
        started = _now()
        clock = time.monotonic()
        if (method in DESTRUCTIVE_METHODS
                and "graphql" not in (url or "").lower()
                and not self._state_changing()):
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
        cookies, _, profile_headers = self._load_profile(profile)
        request_headers = {**profile_headers, **dict(headers or {})}
        try:
            client.cookies.clear()
            client.cookies.update(cookies)
            cookie_header = request_headers.pop("Cookie", None)
            if cookie_header:
                for part in str(cookie_header).split(";"):
                    if "=" in part:
                        k, v = part.split("=", 1)
                        client.cookies.set(k.strip(), v.strip())
            response = await client.request(method, url, headers=request_headers,
                                            content=body)
        except Exception as exc:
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
        left_resp = pairs[0].get("response_normalized") or pairs[0].get("response") or {}
        right_resp = pairs[1].get("response_normalized") or pairs[1].get("response") or {}
        diff = _response_diff({"response": left_resp}, {"response": right_resp})
        material = (diff["body_changed"] or diff["fields_added"]
                    or diff["fields_removed"] or diff["fields_changed"])
        left = int(left_resp.get("status") or 0)
        right = int(right_resp.get("status") or 0)
        allowed_left, allowed_right = _status_allowed(left), _status_allowed(right)
        denied_left, denied_right = _status_denied(left), _status_denied(right)
        if not material:
            # Same body for two identities only counts for object-level kinds
            # (both retrieved the same cross-user object). Vertical falls
            # through so the admin-gate check can decide; horizontal generic
            # endpoints with identical bodies are not a finding.
            same_body = bool(left_resp.get("body_sha256")
                             and left_resp.get("body_sha256") == right_resp.get("body_sha256")
                             and left == right)
            if kind == "vertical":
                pass
            elif not (same_body and allowed_left and allowed_right
                      and kind in ("idor", "bola")):
                return False, "no differential body evidence"
        if kind in ("horizontal", "idor", "bola"):
            if allowed_left and allowed_right:
                return True, "two authorized sessions returned different object data"
            if allowed_left != allowed_right and (denied_left or denied_right):
                return True, "one authorized session was denied while the other succeeded"
            return False, "no cross-profile object data difference or access enforced"
        if kind == "vertical":
            # Correct semantics: a finding is a LOW-privilege identity
            # succeeding where a HIGH-privilege identity is denied, or a
            # low-privilege identity reaching an admin-gated function.
            # (High allowed + low denied is *correct* enforcement.)
            role_left = (pairs[0].get("request") or {}).get("role", "")
            role_right = (pairs[1].get("request") or {}).get("role", "")
            rank_left, rank_right = _role_rank(role_left), _role_rank(role_right)
            if rank_left == rank_right:
                return False, "vertical test requires distinct privilege levels"
            low_allowed = ((allowed_left and rank_left < rank_right)
                           or (allowed_right and rank_right < rank_left))
            high_denied = ((denied_left and rank_left > rank_right)
                           or (denied_right and rank_right > rank_left))
            urls = [str((p.get("request") or {}).get("url", "")) for p in pairs]
            adminish = any(ADMIN_PATH_RE.search(u) for u in urls)
            if low_allowed and high_denied:
                return True, "low-privilege profile succeeded while high-privilege profile was denied"
            if low_allowed and adminish:
                return True, "low-privilege profile reached an admin-gated function (BFLA)"
            return False, "low-privilege access was denied or function is not admin-gated"
        return False, "no access-control difference"

    def _candidate_multi(self, pairs: list[dict], kind: str) -> tuple[bool, str]:
        """Evaluate all profile pairs; any genuine cross-profile difference counts."""
        if len(pairs) < 2:
            return False, "two authorized profiles are required"
        for i in range(len(pairs)):
            for j in range(i + 1, len(pairs)):
                candidate, reason = self._candidate([pairs[i], pairs[j]], kind)
                if candidate:
                    return True, reason
        return False, "no cross-profile object data difference or access enforced"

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
        method = str(endpoint.get("method") or "GET")
        selected = profiles[:self._max_profiles()]

        async def _fetch(profile: dict, object_id: str | None) -> dict:
            materialized = self._materialize(base, endpoint, method, object_id)
            pair = await self._request(
                client, materialized.get("method", method),
                materialized["url"], profile, object_id,
                headers=materialized.get("headers"),
                body=materialized.get("body"))
            pair["request"]["user_ref"] = profile.get("user_ref", "")
            pair["_materialized_url"] = materialized["url"]
            return pair

        # Phase A — baseline: each identity requests its own/default object.
        # Harvest real object ids each identity can see.
        baseline_pairs: list[dict] = []
        substitutions: list[dict] = []
        harvested: dict[str, list[str]] = {}
        for index, profile in enumerate(selected):
            if kind in ("idor", "bola"):
                object_id = str(index + 1)
            elif object_param:
                object_id = "1"
            else:
                object_id = None
            pair = await _fetch(profile, object_id)
            baseline_pairs.append(pair)
            ids = _harvest_ids((pair.get("response") or {}).get("body", ""))
            harvested[str(profile.get("name"))] = ids
            substitutions.append({"profile": profile.get("name"),
                                  "role": profile.get("role"),
                                  "user_ref": profile.get("user_ref", ""),
                                  "object_id": object_id or "",
                                  "location": self._param_location(endpoint, object_param)
                                  if object_param else "query",
                                  "url": _redact_text(pair["_materialized_url"])})

        # Phase B — cross-object: every identity requests the SAME target
        # object (harvested from the owner's baseline when possible). This is
        # the request that actually proves BOLA/IDOR/BFLA.
        if kind == "vertical":
            owner_index = max(range(len(selected)),
                              key=lambda i: _role_rank(selected[i].get("role", "")))
        else:
            owner_index = 0
        owner_name = str(selected[owner_index].get("name"))
        target_id = ""
        if harvested.get(owner_name):
            target_id = harvested[owner_name][0]
        else:
            for ids in harvested.values():
                if ids:
                    target_id = ids[0]
                    break
        if not target_id:
            target_id = "1"
        target_pairs: list[dict] = []
        for profile in selected:
            target_pairs.append(await _fetch(profile, target_id))

        self._normalize_pair(baseline_pairs)
        self._normalize_pair(target_pairs)
        for pair in baseline_pairs + target_pairs:
            pair.pop("_materialized_url", None)
        candidate, reason = self._candidate_multi(target_pairs, kind)
        if not candidate and kind in ("idor", "bola", "horizontal"):
            base_candidate, base_reason = self._candidate_multi(
                baseline_pairs, kind)
            if base_candidate:
                candidate, reason = True, f"baseline differential: {base_reason}"
        ownership = self._ownership(target_pairs, selected)
        if not ownership["violation"]:
            base_ownership = self._ownership(baseline_pairs, selected)
            if base_ownership["violation"]:
                ownership = base_ownership
        if ownership["violation"] and kind in ("idor", "bola", "horizontal"):
            candidate = True
            reason = ownership["reason"]
        matrix = self._matrix(target_pairs)
        diff = (_response_diff(target_pairs[0], target_pairs[1])
                if len(target_pairs) >= 2 else {"body_changed": False})
        baseline_diff = (_response_diff(baseline_pairs[0], baseline_pairs[1])
                         if len(baseline_pairs) >= 2 else {"body_changed": False})
        evidence_diff = diff if diff.get("body_changed") else baseline_diff
        return self._record(endpoint, kind, "candidate" if candidate else "negative", {
            "profiles": [{"name": p.get("name"), "role": p.get("role"),
                          "user_ref": p.get("user_ref", "")}
                         for p in selected],
            "object_param": object_param,
            "candidate_key": FindingCorrelation.candidate_key(
                self.program_id, kind, base, object_param, method),
            "substitutions": substitutions,
            "target_object_id": target_id,
            "owner_profile": owner_name,
            "harvested_ids": harvested,
            "request_response": target_pairs,
            "baseline_request_response": baseline_pairs,
            "diff": evidence_diff,
            "target_diff": diff,
            "baseline_diff": baseline_diff,
            "ownership": ownership,
            "matrix": matrix,
            "reason": reason})

    def _ownership(self, pairs: list[dict], profiles: list[dict]) -> dict:
        """Compare each requester identity to the object owner in the body."""
        rows = []
        violation = False
        reason = "no ownership mismatch detected"
        for pair, profile in zip(pairs, profiles, strict=False):
            requester = str(pair.get("request", {}).get("user_ref")
                            or profile.get("user_ref") or "")
            owner = _owner_id((pair.get("response") or {}).get("body", ""))
            allowed, _ = _permission(int((pair.get("response") or {}).get("status") or 0))
            mismatch = bool(owner and requester and owner != requester)
            if mismatch and allowed:
                violation = True
                reason = (f"requester {requester} accessed object owned by "
                          f"{owner}")
            rows.append({"profile": profile.get("name"),
                         "role": profile.get("role"),
                         "requester": requester, "owner": owner,
                         "allowed": allowed, "mismatch": mismatch})
        return {"violation": violation, "reason": reason, "rows": rows}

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
        profiles_by_name: dict[str, dict] = {}
        if names:
            for name in names:
                profile = self.db.get_auth_profile_by_name(self.program_id, name)
                if profile is not None:
                    profiles_by_name[str(profile.get("name"))] = (
                        self.db.get_auth_profile(self.program_id, int(profile["id"]))
                        or profile)
        else:
            for profile in self.db.list_auth_profiles(self.program_id):
                profiles_by_name[str(profile.get("name"))] = (
                    self.db.get_auth_profile(self.program_id, int(profile["id"]))
                    or profile)
        # Merge the unified identity pool (robust scan_auth_profiles included);
        # pool material wins on name collisions.
        try:
            from ..auth.identity import IdentityPool

            pool = IdentityPool(self.db, self.program_id)
            for ident in pool.list_identities():
                if names and ident.name not in names:
                    continue
                profiles_by_name[ident.name] = {
                    "id": ident.profile_id or ident.legacy_id or 0,
                    "name": ident.name, "role": ident.role or "user",
                    "user_ref": ident.user_ref or ident.name,
                    "_cookies": dict(ident.cookies),
                    "_headers": dict(ident.auth_headers()),
                    "_storage_state": ident.storage_state_for_browser(),
                    "cookies_encrypted": "", "storage_state_encrypted": ""}
        except Exception:
            pass
        if names:
            missing = [n for n in names if n not in profiles_by_name]
            if missing:
                raise ValueError(f"unknown access profile: {missing[0]}")
        profiles = [profiles_by_name[n] for n in names if n in profiles_by_name] \
            if names else list(profiles_by_name.values())
        if self._conf("require_two_profiles", True) and len(profiles) < 2:
            return {"kind": kind, "status": "skipped",
                    "reason": "two authorized profiles are required",
                    "profiles": [p.get("name") for p in profiles],
                    "tests": []}
        endpoints = self.db.list_api_endpoints(self.program_id, limit=5000)
        if not endpoints and not endpoint_ids:
            discovery = CandidateDiscovery(self.db, self.program_id)
            endpoints = [{"id": e.get("source_id"), "path": e.get("url"),
                          "method": e.get("method"),
                          "params": e.get("params") or [], "auth": ""}
                         for e in discovery.iter_endpoints(limit=5000)]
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
                    "user_agent", USER_AGENT)},
                limits=limits) as client:
            for endpoint in endpoints:
                method = str(endpoint.get("method") or "GET").upper()
                is_graphql = "graphql" in str(endpoint.get("path") or "").lower()
                if (method in DESTRUCTIVE_METHODS and not is_graphql
                        and not self._state_changing()):
                    results.append(self._record(
                        endpoint, kind, "blocked", {
                            "reason": "destructive method blocked "
                                      "(set access.state_changing=true to opt in)",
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

    def _severity(self, test: dict) -> str:
        kind = str(test.get("kind") or "")
        if kind in ("vertical", "bola"):
            return "high"
        if kind in ("idor", "horizontal"):
            return "medium"
        return "medium"

    def _confidence(self, test: dict) -> str:
        evidence = test.get("evidence") or {}
        if (evidence.get("ownership") or {}).get("violation"):
            return "high"
        if evidence.get("diff", {}).get("body_changed"):
            return "medium"
        return "low"

    def promote_candidates(self, kind: str | None = None,
                           limit: int = 1000) -> dict:
        """Promote candidate access tests into professional findings."""
        tests = self.db.list_access_tests(self.program_id, limit=5000)
        promoted: list[dict] = []
        for test in tests:
            if str(test.get("status") or "") != "candidate":
                continue
            if kind and str(test.get("kind") or "") != kind.lower():
                continue
            evidence = test.get("evidence") or {}
            if evidence.get("promoted_finding_id"):
                continue
            location = str(evidence.get("path") or "authorization")
            blob = json.dumps(evidence, default=str)
            evidence_id = self.db.create_evidence(
                self.program_id, "access-test",
                f"access-test/{test['id']}.json", _sha(blob), len(blob),
                mime="application/json",
                metadata={"kind": test.get("kind"),
                          "endpoint_id": test.get("endpoint_id")})
            candidate = {
                "title": f"{str(test.get('kind') or 'access').upper()} "
                         f"at {location}",
                "class": str(test.get("kind") or "access"),
                "severity": self._severity(test),
                "confidence": self._confidence(test),
                "location": location,
            }
            finding_id = self.db.create_finding_from_candidate(
                self.program_id, candidate, evidence_id=str(evidence_id))
            self.db.mark_access_test_promoted(int(test["id"]), finding_id)
            promoted.append({"test_id": test["id"],
                             "finding_id": finding_id,
                             "kind": test.get("kind"),
                             "location": location,
                             "severity": candidate["severity"],
                             "confidence": candidate["confidence"]})
            if len(promoted) >= max(1, limit):
                break
        if promoted:
            self.db.add_history(self.program_id, "access_promoted", "cli",
                                {"findings": len(promoted)})
            self._audit().write("access_promoted", program_id=self.program_id,
                                findings=len(promoted))
        return {"promoted": promoted,
                "count": len(promoted)}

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