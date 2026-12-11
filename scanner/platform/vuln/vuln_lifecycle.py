"""Shared vulnerability-testing lifecycle services (Spec 37).

One reusable implementation of discovery, input mining, request materialization,
context analysis, response normalization, the validation standard, and candidate
correlation, so every vulnerability-testing module consumes the same pipeline
instead of being manually fed endpoints/parameters.

Additive only: reuses existing Database read methods and api_testing regexes; no
schema change, no new transport, no simulated findings.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from ...core.db import Database
from ..vuln.api_testing import ID_PARAM_RE, PATH_ID_RE

# Response fields/headers whose values are volatile and must be masked before
# differential comparison (timestamps, nonces, CSRF tokens, request ids, cookies).
VOLATILE_KEY_RE = re.compile(
    r"(?i)^(timestamp|time|date|datetime|nonce|csrf|_csrf|xsrf|_xsrf|"
    r"csrf_?token|xsrf_?token|token|request_?id|requestid|trace_?id|span_?id|"
    r"cache_?control|etag|last_?modified|expires|set-cookie|server|date|"
    r"random|nonce_?value|correlation_?id)$")

VOLATILE_VALUE_RE = re.compile(
    r"(?i)\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z|[+-]\d{2}:?\d{2})?\b"
    r"|\b\d{10,13}\b"
    r"|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")

MASK = "\u2026masked\u2026"
_BODY_LOCATIONS = {"body", "json", "xml", "form", "urlencoded"}
_HEADER_LOCATIONS = {"header", "cookie"}

# Cloud/instance metadata endpoints that must never be reached by any engine.
META_HOSTS = ("169.254.169.254", "metadata.google.internal", "100.100.100.200")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- #
# 1-2. Discovery + input mining
# --------------------------------------------------------------------------- #

@dataclass
class Candidate:
    name: str
    location: str
    endpoint: str
    method: str = "GET"
    source: str = ""
    source_id: int | None = None
    risk: str = ""
    category: str = ""
    value_sample: str = ""
    body_template: str = ""

    def key(self) -> tuple:
        return (self.endpoint.lower(), self.method.upper(), self.name.lower(),
                self.location.lower())


class CandidateDiscovery:
    """Merges existing discovery intelligence into normalized candidate streams."""

    def __init__(self, db: Database, program_id: int):
        self.db = db
        self.program_id = program_id

    def iter_parameters(self, limit: int = 5000):
        seen: set[tuple] = set()

        def emit(c: Candidate):
            if c.name and c.key() not in seen:
                seen.add(c.key())
                return c
            return None

        for row in self.db.list_parameter_intel(self.program_id, limit=limit):
            c = Candidate(
                name=str(row.get("name") or ""),
                location=str(row.get("location") or "query"),
                endpoint=str(row.get("endpoint") or ""),
                method=str(row.get("method") or "GET"),
                source="parameter_intel", source_id=row.get("id"),
                risk=str(row.get("risk") or ""),
                category=str(row.get("category") or ""),
                value_sample=str(row.get("value_sample") or ""))
            out = emit(c)
            if out:
                yield out

        urls = {u["id"]: u for u in self.db.list_crawl_urls(self.program_id)}
        forms_by_url: dict = {}
        try:
            for form in self.db.list_crawl_forms(self.program_id, limit=limit):
                forms_by_url.setdefault(form.get("url_id"), []).append(form)
        except Exception:
            forms_by_url = {}
        for row in self.db.list_crawl_params(self.program_id, limit=limit):
            url = urls.get(row.get("url_id"), {})
            page_url = str(url.get("url") or "")
            endpoint = page_url
            method = str(url.get("method") or "GET")
            location = str(row.get("location") or "query")
            body_template = ""
            # A crawl param recorded from a form field belongs to the
            # form's action/method, not the page that hosted the form.
            for form in forms_by_url.get(row.get("url_id"), []):
                fields = form.get("fields") or []
                if any(str(f.get("name") or "") == str(row.get("name") or "")
                       for f in fields if isinstance(f, dict)):
                    action = str(form.get("action") or "")
                    endpoint = urljoin(page_url, action) if action else page_url
                    method = str(form.get("method") or method)
                    if method.upper() == "POST" and location != "hidden":
                        location = "body"
                    body_template = urlencode({
                        str(f.get("name")): (str(f.get("value") or "") or "test")
                        for f in fields
                        if isinstance(f, dict) and f.get("name")})
                    break
            c = Candidate(
                name=str(row.get("name") or ""),
                location=location,
                endpoint=endpoint,
                method=method,
                source="crawl_param", source_id=row.get("id"),
                value_sample=str(row.get("value_sample") or ""),
                body_template=body_template)
            out = emit(c)
            if out:
                yield out

        for ep in self.iter_endpoints(limit=limit):
            for p in ep.get("params") or []:
                if not isinstance(p, dict):
                    continue
                c = Candidate(
                    name=str(p.get("name") or ""),
                    location=str(p.get("location") or "query"),
                    endpoint=ep.get("url") or ep.get("path") or "",
                    method=str(ep.get("method") or "GET"),
                    source=ep.get("source") or "endpoint",
                    source_id=ep.get("source_id"),
                    value_sample=str(p.get("value_sample") or ""))
                out = emit(c)
                if out:
                    yield out

    def iter_endpoints(self, limit: int = 5000):
        seen: set[tuple] = set()

        def emit(e: dict):
            k = (str(e.get("url") or e.get("path") or "").lower(),
                 str(e.get("method") or "GET").upper())
            if k[0] and k not in seen:
                seen.add(k)
                return e
            return None

        for row in self.db.list_api_endpoints(self.program_id, limit=limit):
            e = {"url": row.get("path"), "method": row.get("method"),
                 "params": row.get("params") or [], "auth": row.get("auth"),
                 "source": "api_endpoint", "source_id": row.get("id")}
            out = emit(e)
            if out:
                yield out
        for row in self.db.list_endpoints(self.program_id, limit=limit):
            e = {"url": row.get("path"), "method": row.get("method"),
                 "params": row.get("params") or [], "auth": "",
                 "source": "endpoint", "source_id": row.get("id")}
            out = emit(e)
            if out:
                yield out
        for row in self.db.list_js_endpoints(self.program_id, limit=limit):
            e = {"url": row.get("url") or row.get("path"),
                 "method": row.get("method"),
                 "params": row.get("params") or [], "auth": "",
                 "source": "js_endpoint", "source_id": row.get("id")}
            out = emit(e)
            if out:
                yield out

    def iter_object_ids(self, limit: int = 5000):
        """Yield (endpoint, method, name, sample) for object-identifier params."""
        for p in self.iter_parameters(limit=limit):
            if ID_PARAM_RE.search(p.name or "") or PATH_ID_RE.search(p.endpoint or ""):
                yield p


# --------------------------------------------------------------------------- #
# 3. Request materialization
# --------------------------------------------------------------------------- #

class RequestMaterializer:
    """Turns a discovered input into a concrete testable HTTP request."""

    def materialize(self, candidate: Candidate, value: str,
                    *, cookies: dict | None = None,
                    base_url: str = "") -> dict:
        location = (candidate.location or "query").lower()
        method = (candidate.method or "GET").upper()
        raw = candidate.endpoint or ""
        headers: dict = {}
        body = ""

        if raw.startswith(("http://", "https://")):
            url = raw
        else:
            base = base_url or ""
            url = urlunsplit(("", "", raw if raw.startswith("/") else "/" + raw, "", "")) \
                if not base else base.rstrip("/") + "/" + raw.lstrip("/")

        parts = urlsplit(url)
        query = parse_qsl(parts.query, keep_blank_values=True)

        if location == "path":
            path = re.sub(r"\{[^{}]+\}", value, parts.path)
            if "{" not in parts.path and candidate.name:
                path = path.rstrip("/") + "/" + value
            url = urlunsplit((parts.scheme, parts.netloc, path,
                              urlencode(query, doseq=True), parts.fragment))
        elif location in _HEADER_LOCATIONS:
            if location == "cookie":
                headers["Cookie"] = f"{candidate.name}={value}"
            else:
                headers[candidate.name] = value
            url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                              urlencode(query, doseq=True), parts.fragment))
        elif location in _BODY_LOCATIONS:
            ctype = ""
            if method in ("GET", "HEAD"):
                query = [(k, v) for k, v in query if k != candidate.name]
                query.append((candidate.name, value))
                url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                  urlencode(query, doseq=True), parts.fragment))
            else:
                ctype = "json" if location == "json" else (
                    "xml" if location == "xml" else "form")
                body = self._body_value(ctype, candidate.name, value)
                headers["Content-Type"] = {
                    "json": "application/json", "xml": "application/xml",
                    "form": "application/x-www-form-urlencoded"}[ctype]
                url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                  urlencode(query, doseq=True), parts.fragment))
        else:  # query (default)
            query = [(k, v) for k, v in query if k != candidate.name]
            query.append((candidate.name, value))
            url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                              urlencode(query, doseq=True), parts.fragment))

        if cookies:
            headers["Cookie"] = "; ".join(
                f"{k}={v}" for k, v in cookies.items())
        return {"method": method, "url": url, "headers": headers, "body": body}

    @staticmethod
    def _body_value(ctype: str, name: str, value: str) -> str:
        if ctype == "json":
            return json.dumps({name: value})
        if ctype == "xml":
            return f"<{name}>{value}</{name}>"
        return urlencode({name: value})


# --------------------------------------------------------------------------- #
# 4. Context analysis
# --------------------------------------------------------------------------- #

class ContextAnalyzer:
    def analyze(self, url: str, headers: dict | None = None,
                body: str = "") -> dict:
        from ..vuln import detect_context
        h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        ctype = h.get("content-type", "")
        is_json = "json" in ctype or (body or "").lstrip()[:1] in ("{", "[")
        is_graphql = "graphql" in (url or "").lower() or "query" in (body or "")[:200]
        return {
            "content_type": ctype,
            "is_json": is_json,
            "is_graphql": is_graphql,
            "reflection": detect_context(body or "", location=url),
        }


# --------------------------------------------------------------------------- #
# 6. Baseline + normalization
# --------------------------------------------------------------------------- #

class ResponseNormalizer:
    """Masks volatile fields so differential comparison reflects real changes."""

    def normalize(self, response: dict) -> dict:
        response = response or {}
        headers = {}
        for k, v in (response.get("headers") or {}).items():
            headers[k] = MASK if VOLATILE_KEY_RE.match(str(k)) else v
        body = str(response.get("body") or "")
        ctype = ""
        for k, v in (response.get("headers") or {}).items():
            if str(k).lower() == "content-type":
                ctype = str(v)
        if "json" in ctype or body.lstrip()[:1] in ("{", "["):
            parsed = _json(body, None)
            if parsed is not None:
                body = json.dumps(self._mask_obj(parsed), sort_keys=True)
            else:
                body = VOLATILE_VALUE_RE.sub(MASK, body)
        else:
            body = VOLATILE_VALUE_RE.sub(MASK, body)
        out = {"status": response.get("status"),
               "headers": headers, "body": body,
               "body_size": response.get("body_size") or len(body),
               "body_sha256": _sha(body)}
        if response.get("elapsed_ms") is not None:
            out["elapsed_ms"] = response.get("elapsed_ms")
        if "reproducible" in response:
            out["reproducible"] = response.get("reproducible")
        if response.get("timing_samples") is not None:
            out["timing_samples"] = response.get("timing_samples")
        return out

    def _mask_obj(self, obj):
        if isinstance(obj, dict):
            return {k: (MASK if VOLATILE_KEY_RE.match(str(k)) else self._mask_obj(v))
                    for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._mask_obj(v) for v in obj]
        if isinstance(obj, str):
            return VOLATILE_VALUE_RE.sub(MASK, obj)
        return obj


# --------------------------------------------------------------------------- #
# 7. Validation standard
# --------------------------------------------------------------------------- #

class ValidationStandard:
    """A candidate is never auto-confirmed; negative control can downgrade."""

    def classify(self, *, differential: bool, negative_triggered: bool,
                 timing: dict | None = None) -> dict:
        if not differential:
            return {"status": "clear", "confidence": "low",
                    "reason": "no differential vs baseline"}
        if negative_triggered:
            return {"status": "needs_manual", "confidence": "low",
                    "reason": "negative control also fired (likely false positive)"}
        if timing is not None:
            if not timing.get("reproducible"):
                return {"status": "needs_manual", "confidence": "low",
                        "reason": "timing not reproducible across repeats"}
            return {"status": "candidate", "confidence": "medium",
                    "reason": "reproducible timing differential"}
        return {"status": "candidate", "confidence": "medium",
                "reason": "differential vs baseline with clean negative control"}


# --------------------------------------------------------------------------- #
# 10. Correlation / dedupe
# --------------------------------------------------------------------------- #

class FindingCorrelation:
    @staticmethod
    def candidate_key(program_id: int, vuln_class: str, location: str,
                      param: str | None, method: str) -> str:
        return _sha("|".join([
            str(program_id), vuln_class.lower(),
            (location or "").lower(), (param or "").lower(),
            (method or "GET").upper()]))


@dataclass
class LifecycleContext:
    """Convenience bundle wiring the services to a program."""
    db: Database
    program_id: int
    discovery: CandidateDiscovery = field(init=False)
    materializer: RequestMaterializer = field(default_factory=RequestMaterializer)
    context: ContextAnalyzer = field(default_factory=ContextAnalyzer)
    normalizer: ResponseNormalizer = field(default_factory=ResponseNormalizer)
    validation: ValidationStandard = field(default_factory=ValidationStandard)
    correlation: FindingCorrelation = field(default_factory=FindingCorrelation)

    def __post_init__(self) -> None:
        self.discovery = CandidateDiscovery(self.db, self.program_id)