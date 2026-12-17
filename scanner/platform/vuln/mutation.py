"""Context-aware payload generation + request mutation engine.

The mutation engine executes *one* controlled deviation from a baseline
request (strip auth, neighbour an object id, flip a privilege field,
switch content type, ...) and answers the research question "did
behaviour change?" via response_analysis.diff_responses. Every executed
mutation is recorded in the DB; meaningful behaviour changes also get
evidence artifacts through the central EvidenceStore when one is
configured.

Safety model (consistent with the rest of the platform):
- GET/HEAD/OPTIONS mutations are read-only and allowed by default.
- State-changing methods (POST/PUT/PATCH/DELETE) require
  ``authorized=True``; otherwise the mutation is returned as blocked
  without sending anything.
- Payloads are canary/marker values, never destructive payloads.
- Secrets in headers/cookies are redacted in summaries.
"""

from __future__ import annotations

from typing import Any, cast

import copy
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from ...core.db import Database
from .evidence import EvidenceStore, redact
from .response_analysis import analyze_response, diff_responses, summarize_response

__all__ = [
    "MUTATORS",
    "SAFE_METHODS",
    "STATE_CHANGING_METHODS",
    "MutationEngine",
    "PayloadGenerator",
    "RequestSpec",
]

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "x-auth-token")


def _marker() -> str:
    return "ENUM" + uuid.uuid4().hex[:10]


@dataclass
class RequestSpec:
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    body: str | None = None
    params: dict = field(default_factory=dict)  # query params (override URL)

    def copy(self) -> RequestSpec:
        return copy.deepcopy(self)

    def effective_url(self) -> str:
        if not self.params:
            return self.url
        parts = urlsplit(self.url)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        query.update({k: str(v) for k, v in self.params.items()
                      if v is not None})
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           urlencode(query), parts.fragment))

    def summary(self) -> dict:
        return {"method": self.method.upper(), "url": self.effective_url(),
                "headers": sorted(
                    k for k in (self.headers or {})),
                "body_preview": redact((self.body or "")[:200]),
                "params": dict(self.params or {})}


# --------------------------------------------------------------------------
# Payload generation (marker based, context = understood parameter kind)
# --------------------------------------------------------------------------

class PayloadGenerator:
    """Generate safe canary payload values for a parameter context.

    ``context`` is the understood-parameter kind/kind-family produced by
    application_understanding.understand_parameter (identifier,
    object_reference, amount, price, email, filename, path, redirect,
    boolean_flag, role, permission, ...). All values are unique-marker
    canaries so reflection/persistence can be detected unambiguously.
    """

    def values_for(self, context: str, value_sample: str = "",
                   count: int = 3) -> list[str]:
        ctx = (context or "").lower()
        marker = _marker()
        if ctx in {"identifier", "object_reference"}:
            base = value_sample.strip()
            vals = []
            if base.isdigit():
                n = int(base)
                vals = [str(n + 1), str(max(0, n - 1)), str(n + 1000)]
            elif re.fullmatch(r"[0-9a-fA-F-]{36}", base or ""):
                vals = [str(uuid.uuid4()), str(uuid.uuid5(
                    uuid.NAMESPACE_URL, base)), marker]
            else:
                vals = [f"{base or 'obj'}-other-{marker}", marker,
                        "00000000-0000-0000-0000-000000000000"]
            return vals[:count]
        if ctx in {"amount", "price"}:
            return ["0", "-1", "0.01"][:count]
        if ctx == "email":
            return [f"research+{marker.lower()}@example.invalid",
                    f"research{marker.lower()}@example.invalid"][:count]
        if ctx == "filename":
            return [f"{marker}.txt", f"../{marker}.txt",
                    f"{marker}.html.png"][:count]
        if ctx == "path":
            return [f"/{marker}", f"../{marker}", f"..\\{marker}"][:count]
        if ctx == "redirect":
            return [f"https://{marker.lower()}.example.invalid/",
                    "//evil.example.invalid/" + marker,
                    "/\\" + marker][:count]
        if ctx == "boolean_flag":
            return ["true", "1", "yes"][:count]
        if ctx in {"role", "permission"}:
            return ["admin", "administrator", "superuser"][:count]
        if ctx == "username":
            return [f"research_{marker.lower()}"][:count]
        if ctx in {"auth_token", "csrf_token"}:
            return [marker, "", "invalid-token-" + marker][:count]
        if ctx == "pagination":
            return ["0", "-1", "999999"][:count]
        if ctx == "sort":
            return [f"{marker} DESC", "(CASE WHEN 1=1 THEN 1 ELSE 0 END)"][:count]
        # Generic interpreted input: marker reflection probes.
        return [marker,
                f"<{marker}>\u0022'{marker}",
                f"{marker}$\u007b{marker}\u007d"][:count]

    def header_values(self, name: str) -> list[str]:
        lname = name.lower()
        marker = _marker()
        if "forward" in lname or lname in {"x-original-url", "x-rewrite-url",
                                           "x-http-method-override"}:
            return [f"https://{marker.lower()}.example.invalid/"]
        if lname == "host":
            return [f"{marker.lower()}.example.invalid"]
        if lname == "referer":
            return [f"https://{marker.lower()}.example.invalid/"]
        return [marker]

    def cookie_values(self, name: str, value_sample: str = "") -> list[str]:
        marker = _marker()
        out = [f"{marker}'"]
        if value_sample.isdigit():
            n = int(value_sample)
            out = [str(n + 1), str(max(0, n - 1)), marker]
        return out

    def json_body(self, template: dict, context: str) -> list[dict]:
        """Deep-copy a JSON template with one context payload substituted."""
        marker = _marker()
        bodies = []
        for val in self.values_for(context):
            body = copy.deepcopy(template)
            if isinstance(body, dict):
                for key, leaf in list(body.items()):
                    if not isinstance(leaf, (dict, list)):
                        body[key] = val
                        break
                else:
                    body["_research_marker"] = marker
            bodies.append(body)
        return bodies

    def graphql_body(self, operation: str) -> str:
        marker = _marker()
        if "introspection" in operation.lower():
            return json.dumps({"query": "{ __schema { queryType { name } } }"})
        return json.dumps({"query": operation.replace("MARKER", marker)})


# --------------------------------------------------------------------------
# Mutators: RequestSpec -> RequestSpec (pure)
# --------------------------------------------------------------------------

def _set_param(spec: RequestSpec, name: str, value: str) -> RequestSpec:
    out = spec.copy()
    parts = urlsplit(out.url)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    if name in query or out.params:
        params = dict(out.params or {})
        params[name] = value
        out.params = params
    else:
        query[name] = value
        out.url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                              urlencode(query), parts.fragment))
    return out


def _get_param(spec: RequestSpec, name: str) -> str:
    if name in (spec.params or {}):
        return str(spec.params[name])
    query = dict(parse_qsl(urlsplit(spec.url).query,
                           keep_blank_values=True))
    return query.get(name, "")


def strip_auth(spec: RequestSpec) -> RequestSpec:
    out = spec.copy()
    out.headers = {k: v for k, v in (out.headers or {}).items()
                   if k.lower() not in _AUTH_HEADERS
                   and not k.lower().endswith("token")}
    return out


def swap_method(spec: RequestSpec, method: str = "GET") -> RequestSpec:
    out = spec.copy()
    out.method = method.upper()
    return out


def neighbor_id_mutation(spec: RequestSpec, param: str,
                         value: str) -> RequestSpec:
    return _set_param(spec, param, value)


def param_value_mutation(spec: RequestSpec, param: str,
                         value: str) -> RequestSpec:
    return _set_param(spec, param, value)


def role_flip(spec: RequestSpec, param: str, value: str) -> RequestSpec:
    return _set_param(spec, param, value)


def boolean_flip(spec: RequestSpec, param: str, value: str) -> RequestSpec:
    return _set_param(spec, param, value)


def content_type_switch(spec: RequestSpec,
                        content_type: str = "application/json") -> RequestSpec:
    out = spec.copy()
    out.headers = {k: v for k, v in (out.headers or {}).items()
                   if k.lower() != "content-type"}
    out.headers["Content-Type"] = content_type
    # If the body parses as a form, re-encode as JSON (classic parser diff).
    if out.body:
        form = dict(parse_qsl(out.body, keep_blank_values=True))
        if form and "=" in out.body:
            out.body = json.dumps(form)
    return out


def header_injection(spec: RequestSpec, name: str, value: str) -> RequestSpec:
    out = spec.copy()
    out.headers = dict(out.headers or {})
    out.headers[name] = value
    return out


def cookie_tamper(spec: RequestSpec, name: str, value: str) -> RequestSpec:
    out = spec.copy()
    headers = dict(out.headers or {})
    cookie = headers.get("Cookie") or headers.get("cookie") or ""
    pairs = dict(p.split("=", 1) for p in
                 (p.strip() for p in cookie.split(";")) if "=" in p)
    pairs[name] = value
    headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in pairs.items())
    out.headers = headers
    return out


def nested_privilege(spec: RequestSpec) -> RequestSpec:
    """Add nested privilege structure to a JSON/form body (mass-assign)."""
    out = spec.copy()
    marker = _marker()
    try:
        data = json.loads(out.body or "")
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        data["role"] = "admin"
        data["is_author"] = True
        raw_user = data.get("user")
        data["user"] = {
            **(raw_user if isinstance(raw_user, dict) else {}),
            "role": "admin"}
        raw_profile = data.get("profile")
        data["profile"] = {
            **(raw_profile if isinstance(raw_profile, dict) else {}),
            "is_admin": True}
        data["_research_marker"] = marker
        out.body = json.dumps(data)
        out.headers = {**dict(out.headers or {}),
                       "Content-Type": "application/json"}
        return out
    form = dict(parse_qsl(out.body or "", keep_blank_values=True))
    form["role"] = "admin"
    form["is_author"] = "true"
    form["user[role]"] = "admin"
    form["_research_marker"] = marker
    out.body = urlencode(form)
    return out


def encoding_mutation(spec: RequestSpec, param: str) -> RequestSpec:
    value = _get_param(spec, param)
    encoded = value.replace("/", "%2f").replace("\\", "%5c") \
        .replace(".", "%2e").replace(" ", "%20")
    if encoded == value:
        encoded = value + "%00" if value else "%2e%2e%2f" + _marker()
    return _set_param(spec, param, encoded)


def body_value_mutation(spec: RequestSpec, field_name: str,
                        value: str) -> RequestSpec:
    """Set a field in a JSON or form body (price/amount/status tamper)."""
    out = spec.copy()
    try:
        data = json.loads(out.body or "")
    except (ValueError, TypeError):
        data = None
    if isinstance(data, dict):
        data[field_name] = value
        out.body = json.dumps(data)
        return out
    form = dict(parse_qsl(out.body or "", keep_blank_values=True))
    form[field_name] = value
    out.body = urlencode(form)
    return out


MUTATORS = {
    "strip_auth": strip_auth,
    "swap_method": swap_method,
    "neighbor_id": neighbor_id_mutation,
    "param_value": param_value_mutation,
    "role_flip": role_flip,
    "boolean_flip": boolean_flip,
    "content_type_switch": content_type_switch,
    "header_injection": header_injection,
    "cookie_tamper": cookie_tamper,
    "nested_privilege": nested_privilege,
    "encoding_mutation": encoding_mutation,
    "body_value": body_value_mutation,
}


# --------------------------------------------------------------------------
# Engine
# --------------------------------------------------------------------------

@dataclass
class MutationEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    transport: httpx.BaseTransport | None = None
    evidence_store: EvidenceStore | None = None
    payloads: PayloadGenerator = field(default_factory=PayloadGenerator)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    transport: httpx.BaseTransport | None = None,
                    evidence_store: EvidenceStore | None = None
                    ) -> MutationEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   transport=transport, evidence_store=evidence_store)

    def _conf(self, name: str, default):
        data = self.cfg or {}
        raw_nested = data.get("research")
        nested = raw_nested if isinstance(raw_nested, dict) else {}
        if name in nested:
            return nested[name]
        if name in data:
            return data[name]
        return default

    def _client(self) -> httpx.Client:
        return httpx.Client(transport=self.transport,
                            follow_redirects=False,
                            timeout=float(self._conf("timeout", 15)))

    def _send(self, client: httpx.Client, spec: RequestSpec) -> dict:
        started = time.monotonic()
        try:
            resp = client.request(spec.method.upper(),
                                  spec.effective_url(),
                                  headers=dict(spec.headers or {}),
                                  content=spec.body)
            elapsed = (time.monotonic() - started) * 1000
            body = resp.text[:65536]
            return {"analysis": analyze_response(
                        resp.status_code,
                        {k: v for k, v in resp.headers.items()}, body,
                        timing_ms=elapsed),
                    "body": body, "error": ""}
        except Exception as exc:  # transport errors recorded, not raised
            return {"analysis": analyze_response(0, {}, ""),
                    "body": "", "error": str(exc)}

    def execute(self, spec: RequestSpec, kind: str,
                description: str = "", authorized: bool = False,
                baseline_spec: RequestSpec | None = None,
                record: bool = True) -> dict:
        """Send baseline + mutated request, diff, record. Safety-gated."""
        method = (spec.method or "GET").upper()
        if method in STATE_CHANGING_METHODS and not authorized:
            return {"executed": False, "blocked": True,
                    "reason": (f"{method} is state-changing; pass "
                               "authorized=True (canary account/opt-in) "
                               "to execute this mutation"),
                    "kind": kind, "url": spec.effective_url()}
        base_spec = baseline_spec or spec.copy()
        # A state-changing baseline distinct from the mutated spec (e.g.
        # method-downgrade comparison) is not sent unless authorized.
        baseline_skipped = (
            (base_spec.method or "GET").upper() in STATE_CHANGING_METHODS
            and not authorized
            and baseline_spec is not None)
        with self._client() as client:
            if baseline_skipped:
                base_out = {"analysis": analyze_response(0, {}, ""),
                            "body": "", "error": ""}
            else:
                base_out = self._send(client, base_spec)
            mut_out = self._send(client, spec)
        if baseline_skipped:
            diff = {"behavior_changed": False, "meaningfulness": 0,
                    "changes": [("baseline not sent (state-changing, "
                                "unauthorized)")],
                    "status_before": 0, "status_after": mut_out["analysis"]["status"],
                    "keys_added": [], "keys_removed": [], "new_flags": [],
                    "lost_flags": [], "permission_signal": False,
                    "timing_delta_ms": None,
                    "summary": "baseline skipped: state-changing and "
                               "not authorized"}
        else:
            diff = diff_responses(cast(dict[Any, Any], base_out["analysis"]), cast(dict[Any, Any], mut_out["analysis"]))
        result = {
            "executed": True, "blocked": False, "kind": kind,
            "description": description or kind,
            "url": spec.effective_url(), "method": method,
            "baseline": base_out["analysis"],
            "mutated": mut_out["analysis"],
            "baseline_summary": summarize_response(cast(dict[Any, Any], base_out["analysis"])),
            "mutated_summary": summarize_response(cast(dict[Any, Any], mut_out["analysis"])),
            "diff": diff, "behavior_changed": diff["behavior_changed"],
            "meaningfulness": diff["meaningfulness"],
            "error": mut_out.get("error") or base_out.get("error") or "",
            "mutation_id": None, "evidence_id": None,
        }
        if record:
            evidence_id = None
            if diff["behavior_changed"] and self.evidence_store is not None:
                try:
                    artifact = json.dumps({
                        "kind": kind, "description": result["description"],
                        "request": redact(spec.summary().__str__()),
                        "baseline": base_out["analysis"],
                        "mutated": mut_out["analysis"], "diff": diff,
                    }, default=str).encode()
                    ev = self.evidence_store.add(
                        "log", data=artifact,
                        tags=["research-mutation", kind],
                        metadata={"url": spec.effective_url(),
                                  "kind": kind,
                                  "meaningfulness": diff["meaningfulness"]})
                    evidence_id = int(ev["id"]) if isinstance(ev, dict) \
                        and ev.get("id") else None
                except Exception:
                    evidence_id = None
            result["evidence_id"] = evidence_id
            try:
                result["mutation_id"] = self.db.record_mutation(
                    self.program_id, spec.url, kind,
                    description=result["description"],
                    request_summary=spec.summary(),
                    response_summary={
                        "baseline": result["baseline_summary"],
                        "mutated": result["mutated_summary"]},
                    diff_summary=diff,
                    behavior_changed=bool(diff["behavior_changed"]),
                    evidence_id=evidence_id)
            except Exception:
                result["mutation_id"] = None
        return result

    def run_mutators(self, spec: RequestSpec, authorized: bool = False,
                     kinds: list[str] | None = None,
                     record: bool = True) -> list[dict]:
        """Apply the standard safe mutators applicable to a spec."""
        results: list[dict] = []
        wanted = kinds or list(MUTATORS.keys())
        # Baseline is sent once per execute(); keep mutation list small.
        if "strip_auth" in wanted:
            results.append(self.execute(
                strip_auth(spec), "strip_auth",
                "Remove credentials; enforcement = 401/403/login redirect",
                authorized=authorized, baseline_spec=spec.copy(),
                record=record))
        if "swap_method" in wanted and spec.method.upper() != "GET":
            results.append(self.execute(
                swap_method(spec, "GET"), "swap_method",
                "Downgrade method to GET (method-based auth gaps)",
                authorized=authorized, baseline_spec=spec.copy(),
                record=record))
        if "content_type_switch" in wanted and spec.body:
            results.append(self.execute(
                content_type_switch(spec), "content_type_switch",
                "Switch form body to JSON (parser-differential)",
                authorized=authorized, baseline_spec=spec.copy(),
                record=record))
        if "nested_privilege" in wanted and spec.body:
            results.append(self.execute(
                nested_privilege(spec), "nested_privilege",
                "Inject nested privilege fields (mass assignment)",
                authorized=authorized, baseline_spec=spec.copy(),
                record=record))
        return results
