from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ...version import USER_AGENT
from ..infra import EgressGuard

API_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
DESTRUCTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
TEST_KINDS = {"idor", "bola", "ratelimit", "sensitive", "massassign", "graphql"}
ID_PARAM_RE = re.compile(
    r"(?i)(?:^|[_-])(?:id|uuid|guid|key|object|account|user|customer|order|"
    r"invoice|payment|subscription|project|team|group|file|document)(?:[_-]|$)")
PATH_ID_RE = re.compile(
    r"(?i)(?:^|/)(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|"
    r"\{[^{}]+\})(?:/|$)")
PII_KEYS = {
    "email", "e-mail", "emailaddress", "phone", "phonenumber", "mobile",
    "ssn", "socialsecurity", "social_security", "dob", "dateofbirth",
    "birthdate", "address", "street", "postal", "postalcode", "zipcode",
    "passport", "driverlicense", "license", "iban", "accountnumber",
    "cardnumber", "cvv", "cvc", "taxid", "nationalid",
}
SECRET_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "accesstoken",
    "access_token", "refreshtoken", "refresh_token", "apikey", "api_key",
    "authorization", "cookie", "set-cookie", "privatekey", "private_key",
    "clientsecret", "client_secret", "session", "sessionid", "session_id",
}
RATE_HEADERS = (
    "ratelimit", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
    "x-ratelimit", "x-ratelimit-limit", "x-ratelimit-remaining",
    "x-ratelimit-reset", "x-rate-limit", "x-rate-limit-limit",
    "x-rate-limit-remaining", "x-rate-limit-reset", "retry-after",
)
GRAPHQL_INTROSPECTION = json.dumps({
    "query": "query IntrospectionQuery { __schema { queryType { name } "
             "types { kind name fields { name } } } }"
}, separators=(",", ":"))


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


def _redact_text(value: str | bytes, limit: int = 1000) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    text = (value or "")[:limit]
    text = re.sub(r"AKIA[0-9A-Z]{16}", "<redacted>", text)
    text = re.sub(r"AIza[0-9A-Za-z\-_]{35}", "<redacted>", text)
    text = re.sub(r"sk_(?:live|test)_[0-9A-Za-z]{16,}", "<redacted>", text)
    text = re.sub(
        r"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+",
        "<redacted>", text)
    text = re.sub(r"(?i)(authorization\s*[:=]\s*)([^\s,;]+)",
                  r"\1<redacted>", text)
    text = re.sub(r"(?i)(cookie\s*[:=]\s*)([^\n]+)", r"\1<redacted>", text)
    text = re.sub(
        r"(?i)(api[_-]?key|secret|token|password)(\s*[:=]\s*)([\"']?)"
        r"[^\"'\s,;]+", r"\1\2\3<redacted>", text)
    return text


def _redact_headers(headers: dict | None) -> dict:
    out: dict[str, str] = {}
    for key, value in (headers or {}).items():
        lower = str(key).lower()
        if lower in SECRET_KEYS or lower.startswith("x-api-") or lower == "set-cookie":
            out[lower] = "<redacted>"
        else:
            out[lower] = _redact_text(str(value), 500)
    return out


def _flatten(value, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.update(_flatten(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value[:20]):
            path = f"{prefix}[{index}]"
            out.update(_flatten(item, path))
    else:
        out[prefix or "$"] = _redact_text(str(value), 500)
    return out


def _classify_field(path: str, value: str) -> str | None:
    leaf = path.rsplit(".", 1)[-1].split("[", 1)[0].lower()
    compact = leaf.replace("_", "").replace("-", "")
    if compact in {k.replace("_", "").replace("-", "") for k in SECRET_KEYS}:
        return "secret"
    if compact in {k.replace("_", "").replace("-", "") for k in PII_KEYS}:
        return "pii"
    if any(token in compact for token in ("password", "secret", "token",
                                          "apikey", "cookie")):
        return "secret"
    if any(token in compact for token in ("email", "phone", "ssn", "passport",
                                          "address", "account", "card")):
        return "pii"
    return None


def _body_json(body: str):
    value = _json(body, None)
    return value if isinstance(value, (dict, list)) else None


def _response_diff(left: dict, right: dict) -> dict:
    a = left.get("response") or {}
    b = right.get("response") or {}
    a_fields = _flatten(_body_json(a.get("body", "")) or {})
    b_fields = _flatten(_body_json(b.get("body", "")) or {})
    changed = sorted(
        key for key in set(a_fields) | set(b_fields)
        if a_fields.get(key) != b_fields.get(key))
    return {
        "status_left": a.get("status", 0),
        "status_right": b.get("status", 0),
        "body_hash_left": a.get("body_sha256", ""),
        "body_hash_right": b.get("body_sha256", ""),
        "body_changed": a.get("body_sha256", "") != b.get("body_sha256", ""),
        "fields_added": sorted(set(b_fields) - set(a_fields)),
        "fields_removed": sorted(set(a_fields) - set(b_fields)),
        "fields_changed": changed,
        "field_count_left": len(a_fields),
        "field_count_right": len(b_fields),
    }


def _resolve_ref(data: dict, value: dict) -> dict:
    ref = value.get("$ref") if isinstance(value, dict) else None
    if not ref or not ref.startswith("#/"):
        return value if isinstance(value, dict) else {}
    node = data
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            return {}
        node = node[part]
    return node if isinstance(node, dict) else {}


def _base_url(data: dict) -> str:
    servers = data.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        return str(servers[0]["url"]).rstrip("/")
    host = data.get("host")
    if host:
        schemes = data.get("schemes") or ["https"]
        base_path = data.get("basePath") or ""
        return f"{schemes[0]}://{host}{base_path}".rstrip("/")
    return ""


def _auth_type(data: dict, operation: dict) -> str:
    security = operation.get("security", data.get("security"))
    if security is not None and not security:
        return "none"
    if not security:
        return "unknown"
    schemes = data.get("components", {}).get("securitySchemes", {}) or {}
    types: list[str] = []
    for requirement in security:
        if not isinstance(requirement, dict):
            continue
        for name in requirement:
            scheme = schemes.get(name) or {}
            scheme_type = str(scheme.get("type", "")).lower()
            if scheme_type == "http":
                types.append(str(scheme.get("scheme", "http")).lower())
            elif scheme_type == "apikey":
                types.append("apikey")
            elif scheme_type in ("oauth2", "openidconnect"):
                types.append(scheme_type)
            else:
                types.append(scheme_type or "unknown")
    return "+".join(sorted(set(types))) if types else "unknown"


def _parameter_rows(data: dict, operation: dict) -> list[dict]:
    rows: list[dict] = []
    for raw in operation.get("parameters") or []:
        param = _resolve_ref(data, raw)
        name = param.get("name")
        if not name:
            continue
        schema = param.get("schema") or {}
        rows.append({"name": str(name),
                     "location": str(param.get("in", "query")),
                     "required": bool(param.get("required", False)),
                     "type": str(schema.get("type", "string"))})
    content = ((operation.get("requestBody") or {}).get("content") or {})
    for media in content.values():
        schema = _resolve_ref(data, media.get("schema") or {})
        for name, prop in (schema.get("properties") or {}).items():
            prop = _resolve_ref(data, prop)
            rows.append({"name": str(name), "location": "body",
                         "required": name in (schema.get("required") or []),
                         "type": str(prop.get("type", "string"))})
    return rows


def _response_rows(operation: dict) -> list[dict]:
    rows: list[dict] = []
    for code, response in (operation.get("responses") or {}).items():
        response = response if isinstance(response, dict) else {}
        content = response.get("content") or {}
        rows.append({"code": str(code),
                     "description": str(response.get("description", "")),
                     "content_types": sorted(str(k) for k in content)})
    return rows


def parse_openapi(data: dict, source: str = "") -> list[dict]:
    base = _base_url(data)
    out: list[dict] = []
    for path, item in (data.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, operation in item.items():
            method = str(method).upper()
            if method not in API_METHODS or not isinstance(operation, dict):
                continue
            merged = dict(operation)
            merged["parameters"] = (item.get("parameters") or []) + (
                operation.get("parameters") or [])
            url = urljoin(base + "/", str(path).lstrip("/")) if base else str(path)
            out.append({
                "method": method,
                "path": url,
                "params": _parameter_rows(data, merged),
                "auth_type": _auth_type(data, merged),
                "responses": _response_rows(merged),
                "source": source or "openapi",
                "spec_excerpt": json.dumps({"path": path, "operation": operation},
                                           default=str)[:2000],
            })
    return out


def parse_postman(data: dict, source: str = "") -> list[dict]:
    out: list[dict] = []

    def walk(items: list) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            if "item" in item and isinstance(item["item"], list):
                walk(item["item"])
                continue
            request = item.get("request") or {}
            method = str(request.get("method", "GET")).upper()
            if method not in API_METHODS:
                continue
            raw_url = request.get("url") or {}
            if isinstance(raw_url, dict):
                url = str(raw_url.get("raw", ""))
                query = raw_url.get("query") or []
            else:
                url = str(raw_url)
                query = []
            params = [{"name": str(q.get("key", "")),
                       "location": "query",
                       "required": False,
                       "type": "string"} for q in query if q.get("key")]
            body = request.get("body") or {}
            if body.get("raw"):
                params.append({"name": "$body", "location": "body",
                               "required": True, "type": "raw"})
            auth = (request.get("auth") or {}).get("type", "unknown")
            responses = [{"code": str(r.get("code", "")),
                          "description": str(r.get("name", "")),
                          "content_types": []}
                         for r in (item.get("response") or [])]
            out.append({"method": method, "path": url, "params": params,
                        "auth_type": str(auth or "unknown"),
                        "responses": responses, "source": source or "postman",
                        "spec_excerpt": json.dumps(item, default=str)[:2000]})

    walk(data.get("item") or [])
    return out


def parse_graphql_schema(text: str) -> dict:
    body = text or ""
    types = sorted(set(re.findall(
        r"(?m)^\s*(?:type|interface|input|enum|scalar|union)\s+([A-Za-z_]\w*)",
        body)))
    queries: list[str] = []
    match = re.search(r"(?ms)^\s*type\s+Query\s*\{(.*?)\}", body)
    if match:
        queries = re.findall(r"([A-Za-z_]\w*)\s*(?:\(|:)",
                             match.group(1))
    return {"schema_hash": _sha(body), "types": types,
            "queries": sorted(set(queries))}


def parse_graphql_introspection(text: str) -> dict:
    data = _json(text, {})
    schema = (((data or {}).get("data") or {}).get("__schema") or {})
    types = sorted({str(row.get("name")) for row in (schema.get("types") or [])
                    if isinstance(row, dict) and row.get("name")})
    queries = sorted({str(field.get("name"))
                      for row in (schema.get("types") or [])
                      if isinstance(row, dict) and row.get("name") == "Query"
                      for field in (row.get("fields") or [])
                      if isinstance(field, dict) and field.get("name")})
    return {"schema_hash": _sha(text), "types": types, "queries": queries}


def graphql_query_metrics(query: str) -> dict:
    text = query or ""
    depth = 0
    max_depth = 0
    fields = 0
    for char in text:
        if char == "{":
            depth += 1
            max_depth = max(max_depth, depth)
            fields += 1
        elif char == "}":
            depth = max(0, depth - 1)
    return {"depth": max_depth, "fields": fields,
            "complexity": fields * max(1, max_depth)}


def detect_format(path: str, text: str) -> str:
    lower = str(path).lower()
    if lower.endswith((".graphql", ".gql")):
        return "graphql"
    stripped = (text or "").lstrip()
    if stripped.startswith(("{", "[")):
        data = _json(stripped, {})
        if isinstance(data, dict):
            if "openapi" in data or "swagger" in data or "paths" in data:
                return "openapi"
            if "item" in data:
                return "postman"
            if "__schema" in data or "__schema" in (data.get("data") or {}):
                return "graphql"
    if "type Query" in text or re.search(r"(?m)^\s*type\s+\w+", text):
        return "graphql"
    if "openapi" in text or "swagger" in text:
        return "openapi"
    return "openapi"


@dataclass
class ApiTestingEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> ApiTestingEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _api_cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("api") if isinstance(data.get("api"), dict) else {}
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        return {"api": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._api_cfg()
        if name in cfg["api"]:
            return cfg["api"][name]
        flat = f"api_{name}"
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
            raise ScopeError(f"invalid API target: {url}")
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope API target: {host}")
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
            raise ScopeError(f"cannot resolve API base URL for {path!r}")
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

    def _load_session(self, name: str) -> tuple[dict, dict | None]:
        session = self.db.get_crawl_session(self.program_id, name)
        if not session:
            raise ValueError(f"unknown authorized API identity: {name}")
        from cryptography.fernet import Fernet

        from ...core.crypto_store import load_key
        key = load_key()
        cookies = {}
        if session.get("cookies_encrypted"):
            cookies = json.loads(Fernet(key).decrypt(
                session["cookies_encrypted"].encode()).decode())
        storage_state = None
        if session.get("storage_state_encrypted"):
            storage_state = json.loads(Fernet(key).decrypt(
                session["storage_state_encrypted"].encode()).decode())
        return cookies, storage_state

    async def _request(self, client: httpx.AsyncClient, method: str, url: str,
                       headers: dict | None = None,
                       cookies: dict | None = None,
                       content: bytes | str | None = None,
                       allow_destructive: bool | None = None) -> dict:
        method = method.upper()
        started = _now()
        clock = time.monotonic()
        allowed = (self._conf("allow_destructive", False)
                   if allow_destructive is None else allow_destructive)
        if method in DESTRUCTIVE_METHODS and not allowed:
            return {"request": {"method": method, "url": _redact_text(url),
                                "headers": _redact_headers(headers),
                                "body": _redact_text(content or "")},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": "destructive method blocked",
                    "started_at": started, "elapsed_ms": 0}
        try:
            host = self._guard(url)
        except ScopeError as exc:
            return {"request": {"method": method, "url": _redact_text(url),
                                "headers": _redact_headers(headers),
                                "body": _redact_text(content or "")},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": str(exc),
                    "started_at": started, "elapsed_ms": 0}
        if not self._egress_ok(host):
            return {"request": {"method": method, "url": _redact_text(url),
                                "headers": _redact_headers(headers),
                                "body": _redact_text(content or "")},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": f"egress guard blocked {host}",
                    "started_at": started, "elapsed_ms": 0}
        try:
            if cookies is not None:
                client.cookies.clear()
                client.cookies.update(cookies)
            response = await client.request(
                method, url, headers=headers, content=content)
        except Exception as exc:
            return {"request": {"method": method, "url": _redact_text(url),
                                "headers": _redact_headers(headers),
                                "body": _redact_text(content or "")},
                    "response": {"status": 0, "headers": {}, "body": "",
                                 "body_sha256": _sha(""), "body_size": 0},
                    "final_url": url, "error": str(exc),
                    "started_at": started,
                    "elapsed_ms": int((time.monotonic() - clock) * 1000)}
        body = response.text[:int(self._conf("max_body", 65536))]
        return {
            "request": {"method": method, "url": _redact_text(str(response.request.url)),
                        "headers": _redact_headers(dict(response.request.headers)),
                        "body": _redact_text(content or "")},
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

    def _spec_excerpt(self, endpoint: dict) -> str:
        spec_id = endpoint.get("spec_id")
        if not spec_id:
            return ""
        spec = self.db.get_api_spec(self.program_id, int(spec_id))
        if not spec:
            return ""
        return json.dumps({"id": spec["id"], "format": spec["format"],
                           "source": spec["source"],
                           "content_hash": spec["content_hash"]})[:1000]

    def _record(self, endpoint: dict, kind: str, status: str,
                evidence: dict) -> dict:
        evidence = dict(evidence)
        evidence.setdefault("program_id", self.program_id)
        evidence.setdefault("endpoint_id", endpoint.get("id"))
        evidence.setdefault("method", endpoint.get("method"))
        evidence.setdefault("path", endpoint.get("path"))
        evidence.setdefault("kind", kind)
        evidence.setdefault("timestamp", _now())
        evidence.setdefault("spec_excerpt", self._spec_excerpt(endpoint))
        test_id = self.db.record_api_test(
            self.program_id, int(endpoint["id"]), kind, status, evidence)
        return {"id": test_id, "endpoint_id": endpoint["id"], "kind": kind,
                "status": status, "evidence": evidence}

    def import_spec(self, spec_path: str, source: str | None = None) -> dict:
        path = Path(spec_path)
        text = path.read_text(encoding="utf-8")
        fmt = detect_format(str(path), text)
        source_value = source or str(path)
        content_hash = _sha(text)
        spec_id = self.db.add_api_spec(self.program_id, fmt, source_value,
                                       content_hash)
        removed = self.db.clear_api_spec_endpoints(self.program_id, spec_id)
        endpoints: list[dict] = []
        graphql = False
        if fmt == "graphql":
            parsed = (parse_graphql_introspection(text)
                      if text.lstrip().startswith("{")
                      else parse_graphql_schema(text))
            graphql_path = (source_value if source_value.startswith(
                ("http://", "https://")) else "/graphql")
            endpoint_id = self.db.add_api_endpoint(
                self.program_id, "POST", graphql_path,
                params=[], auth="unknown", response_types=[],
                source="graphql", spec_id=spec_id, auth_type="unknown",
                responses=[])
            self.db.add_api_graphql(endpoint_id, parsed["schema_hash"],
                                    parsed["types"], parsed["queries"])
            graphql = True
            endpoints.append({"method": "POST", "path": graphql_path})
        else:
            data = _json(text, {})
            if not isinstance(data, dict):
                raise ValueError(f"unsupported API spec: {spec_path}")
            parsed_rows = (parse_postman(data, source_value)
                           if fmt == "postman" else parse_openapi(data, source_value))
            for row in parsed_rows:
                endpoint_id = self.db.add_api_endpoint(
                    self.program_id, row["method"], row["path"],
                    params=row["params"], auth=row["auth_type"],
                    response_types=row["responses"], source=fmt,
                    spec_id=spec_id, auth_type=row["auth_type"],
                    responses=row["responses"])
                endpoints.append({"id": endpoint_id, "method": row["method"],
                                  "path": row["path"]})
                if "graphql" in row["path"].lower():
                    self.db.add_api_graphql(endpoint_id, _sha(row["path"]),
                                            [], [])
                    graphql = True
        self.db.add_history(self.program_id, "api_spec_imported", "cli",
                            {"spec_id": spec_id, "format": fmt,
                             "source": source_value,
                             "content_hash": content_hash,
                             "endpoints": len(endpoints)})
        self._audit().write("api_spec_imported", program_id=self.program_id,
                            spec_id=spec_id, format=fmt,
                            endpoints=len(endpoints), source=source_value)
        return {"spec_id": spec_id, "format": fmt, "source": source_value,
                "content_hash": content_hash, "endpoints": len(endpoints),
                "removed_stale_endpoints": removed, "graphql": graphql}

    def discover(self, job_id: int | None = None, limit: int = 500) -> dict:
        existing = {(str(row.get("method", "")).upper(),
                     str(row.get("path", "")))
                    for row in self.db.list_api_endpoints(self.program_id,
                                                          limit=5000)}
        added = 0
        graphql = 0
        for row in self.db.list_crawl_urls(self.program_id, job_id, limit=limit):
            url = str(row.get("url") or "")
            method = str(row.get("method") or "GET").upper()
            key = (method, url)
            if not url or key in existing:
                continue
            params = [{"name": name, "location": "query", "required": False,
                       "type": "string"}
                      for name in sorted({k for k, _ in parse_qsl(
                          urlsplit(url).query, keep_blank_values=True)})]
            endpoint_id = self.db.add_api_endpoint(
                self.program_id, method, url, params=params, auth="unknown",
                response_types=[str(row.get("content_type") or "")],
                source="crawl", auth_type="unknown", responses=[])
            existing.add(key)
            added += 1
            if "graphql" in url.lower():
                self.db.add_api_graphql(endpoint_id, _sha(url), [], [])
                graphql += 1
        for row in self.db.list_js_endpoints(self.program_id, limit=limit):
            url = str(row.get("url") or "")
            method = str(row.get("method") or "GET").upper()
            key = (method, url)
            if not url or key in existing:
                continue
            params = [{"name": str(name), "location": "query",
                       "required": False, "type": "string"}
                      for name in (row.get("params") or [])]
            endpoint_id = self.db.add_api_endpoint(
                self.program_id, method, url, params=params, auth="unknown",
                response_types=[], source="js", auth_type="unknown",
                responses=[])
            existing.add(key)
            added += 1
            if "graphql" in url.lower():
                self.db.add_api_graphql(endpoint_id, _sha(url), [], [])
                graphql += 1
        self.db.add_history(self.program_id, "api_discovered", "cli",
                            {"job_id": job_id, "endpoints": added,
                             "graphql": graphql})
        self._audit().write("api_discovered", program_id=self.program_id,
                            job_id=job_id, endpoints=added, graphql=graphql)
        return {"endpoints": added, "graphql": graphql,
                "total": len(self.db.list_api_endpoints(self.program_id,
                                                        limit=5000))}

    def _object_param(self, endpoint: dict) -> str:
        for param in endpoint.get("params") or []:
            if not isinstance(param, dict):
                continue
            name = str(param.get("name") or "")
            if ID_PARAM_RE.search(name):
                return name
        match = PATH_ID_RE.search(str(endpoint.get("path") or ""))
        return match.group(0).strip("/") if match else ""

    async def _test_idor(self, client: httpx.AsyncClient, endpoint: dict,
                         identities: list[str], kind: str = "idor") -> dict:
        object_param = self._object_param(endpoint)
        if not object_param:
            return self._record(endpoint, kind, "negative", {
                "reason": "no object identifier parameter detected",
                "object_param": ""})
        if len(identities) < 2:
            return self._record(endpoint, kind, "skipped", {
                "reason": "two authorized identities are required",
                "object_param": object_param,
                "identities": sorted(identities)})
        url_a = self._materialize_url(self._endpoint_url(endpoint), endpoint, "1")
        url_b = self._materialize_url(self._endpoint_url(endpoint), endpoint, "2")
        cookies_a, _ = self._load_session(identities[0])
        cookies_b, _ = self._load_session(identities[1])
        left = await self._request(client, "GET", url_a, cookies=cookies_a)
        right = await self._request(client, "GET", url_b, cookies=cookies_b)
        diff = _response_diff(left, right)
        la = (left.get("response") or {}).get("status", 0)
        rb = (right.get("response") or {}).get("status", 0)
        candidate = (200 <= la < 300 and 200 <= rb < 300 and diff["body_changed"])
        status = "candidate" if candidate else "negative"
        return self._record(endpoint, kind, status, {
            "object_param": object_param,
            "identities": [identities[0], identities[1]],
            "substitutions": [
                {"identity": identities[0], "object_id": "1",
                 "url": _redact_text(url_a)},
                {"identity": identities[1], "object_id": "2",
                 "url": _redact_text(url_b)}],
            "request_response": [left, right], "diff": diff,
            "reason": ("two authorized sessions returned different object data"
                       if candidate else
                       "no cross-identity object data difference or access enforced")})

    async def _test_bola(self, client: httpx.AsyncClient, endpoint: dict,
                         identities: list[str]) -> dict:
        return await self._test_idor(client, endpoint, identities, kind="bola")

    async def _test_ratelimit(self, client: httpx.AsyncClient,
                              endpoint: dict) -> dict:
        url = self._materialize_url(self._endpoint_url(endpoint), endpoint)
        maximum = int(self._conf("max_requests", 20))
        delay = float(self._conf("request_delay", 0.05))
        pairs: list[dict] = []
        statuses: list[int] = []
        limit_headers: dict[str, str] = {}
        stopped = False
        for _ in range(max(1, maximum)):
            pair = await self._request(client, "GET", url)
            pairs.append(pair)
            response = pair.get("response") or {}
            status = int(response.get("status") or 0)
            statuses.append(status)
            for key, value in (response.get("headers") or {}).items():
                if key.lower() in RATE_HEADERS:
                    limit_headers[key.lower()] = value
            if status == 429:
                stopped = True
                break
            if delay:
                await asyncio.sleep(delay)
        candidate = bool(limit_headers or 429 in statuses)
        return self._record(endpoint, "ratelimit", "candidate" if candidate else "negative", {
            "requests_sent": len(pairs), "statuses": statuses,
            "limit_headers": limit_headers, "stopped_on_429": stopped,
            "request_response": pairs,
            "reason": ("rate-limit signal observed" if candidate else
                       "no 429 or rate-limit headers observed")})

    async def _test_sensitive(self, client: httpx.AsyncClient,
                              endpoint: dict) -> dict:
        url = self._materialize_url(self._endpoint_url(endpoint), endpoint)
        pair = await self._request(client, "GET", url)
        body = (pair.get("response") or {}).get("body", "")
        parsed = _body_json(body)
        fields = _flatten(parsed or {})
        classified = []
        for path, value in fields.items():
            kind = _classify_field(path, value)
            if kind:
                classified.append({"path": path, "classification": kind,
                                   "redacted_preview": "<redacted>"})
        candidate = bool(classified)
        return self._record(endpoint, "sensitive", "candidate" if candidate else "negative", {
            "request_response": pair, "fields": classified,
            "reason": ("sensitive response fields classified" if candidate else
                       "no PII or secret field names detected")})

    async def _test_massassign(self, client: httpx.AsyncClient,
                               endpoint: dict) -> dict:
        params = [p for p in (endpoint.get("params") or [])
                  if isinstance(p, dict)]
        body_params = [p for p in params
                       if str(p.get("location", "")).lower() == "body"]
        observed = {str(p.get("name", "")) for p in params}
        duplicates = sorted({str(p.get("name", "")) for p in params
                             if str(p.get("name", "")) and
                             sum(1 for q in params
                                 if str(q.get("name", "")) == str(p.get("name", ""))) > 1})
        privileged = sorted({
            str(p.get("name", "")) for p in body_params
            if re.search(r"(?i)(?:^|[_-])(?:role|admin|is_?admin|privilege|"
                         r"permission|user_?id|account_?id|plan|verified|"
                         r"email_?verified)(?:[_-]|$)",
                         str(p.get("name", ""))) or
            str(p.get("name", "")).lower() in {"role", "admin", "isadmin",
                                               "privilege", "permission"}})
        candidate = bool(body_params and (duplicates or privileged))
        return self._record(endpoint, "massassign", "candidate" if candidate else "negative", {
            "spec_body_params": [p.get("name") for p in body_params],
            "observed_params": sorted(observed),
            "duplicate_params": duplicates,
            "privileged_params": privileged,
            "allow_destructive": bool(self._conf("allow_destructive", False)),
            "reason": ("spec/observed parameter pollution candidates" if candidate else
                       "no mass-assignment candidate in stored spec/observed params")})

    async def _test_graphql(self, client: httpx.AsyncClient,
                            endpoint: dict) -> dict:
        url = self._materialize_url(self._endpoint_url(endpoint), endpoint)
        introspection = bool(self._conf("graphql_introspection", False))
        pair = None
        parsed = None
        if introspection:
            pair = await self._request(
                client, "POST", url,
                headers={"content-type": "application/json"},
                content=GRAPHQL_INTROSPECTION, allow_destructive=True)
            parsed = parse_graphql_introspection(
                (pair.get("response") or {}).get("body", ""))
            self.db.add_api_graphql(int(endpoint["id"]), parsed["schema_hash"],
                                    parsed["types"], parsed["queries"])
        stored = self.db.list_api_graphql(self.program_id, limit=200)
        schema = next((row for row in stored
                       if int(row.get("endpoint_id") or 0) == int(endpoint["id"])),
                      None)
        metrics = [graphql_query_metrics(q) for q in
                   ((schema or {}).get("queries") or [])]
        max_depth = max([int(m["depth"]) for m in metrics] or [0])
        complexity = sum(int(m["complexity"]) for m in metrics)
        candidate = bool(introspection and parsed and
                         (max_depth > 5 or complexity > 100))
        return self._record(endpoint, "graphql", "candidate" if candidate else "negative", {
            "introspection_enabled": introspection,
            "request_response": pair,
            "schema_hash": (schema or {}).get("schema_hash", ""),
            "types": (schema or {}).get("types", []),
            "queries": (schema or {}).get("queries", []),
            "max_depth": max_depth, "complexity": complexity,
            "field_suggestions": ((schema or {}).get("types") or [])[:50],
            "reason": ("GraphQL introspection/complexity candidate" if candidate else
                       "no GraphQL introspection/complexity candidate")})

    async def run_tests(self, kind: str, endpoint_ids: list[int] | None = None,
                        limit: int = 100, authorized: bool = False,
                        identities: list[str] | None = None) -> dict:
        kind = kind.lower()
        if kind not in TEST_KINDS:
            raise ValueError(f"unknown API test kind: {kind}")
        if not authorized:
            return {"kind": kind, "status": "skipped",
                    "reason": "explicit authorization is required",
                    "tests": []}
        endpoints = self.db.list_api_endpoints(self.program_id, limit=5000)
        if endpoint_ids:
            wanted = {int(i) for i in endpoint_ids}
            endpoints = [e for e in endpoints if int(e["id"]) in wanted]
        endpoints = endpoints[:max(1, limit)]
        identities = identities or []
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
                if method in DESTRUCTIVE_METHODS and not self._conf(
                        "allow_destructive", False) and kind != "graphql":
                    results.append(self._record(
                        endpoint, kind, "blocked", {
                            "reason": "destructive method blocked",
                            "method": method}))
                    continue
                if kind in ("idor", "bola"):
                    result = (await self._test_idor(client, endpoint, identities)
                              if kind == "idor" else
                              await self._test_bola(client, endpoint, identities))
                elif kind == "ratelimit":
                    result = await self._test_ratelimit(client, endpoint)
                elif kind == "sensitive":
                    result = await self._test_sensitive(client, endpoint)
                elif kind == "massassign":
                    result = await self._test_massassign(client, endpoint)
                else:
                    result = await self._test_graphql(client, endpoint)
                results.append(result)
                if float(self._conf("request_delay", 0.05)):
                    await asyncio.sleep(float(self._conf("request_delay", 0.05)))
        self.db.add_history(self.program_id, "api_tests_run", "cli",
                            {"kind": kind, "endpoints": len(results),
                             "authorized": True})
        self._audit().write("api_tests_run", program_id=self.program_id,
                            kind=kind, endpoints=len(results), authorized=True)
        return {"kind": kind, "status": "ok", "tests": results,
                "candidate": sum(1 for r in results
                                 if r.get("status") == "candidate"),
                "negative": sum(1 for r in results
                                if r.get("status") == "negative"),
                "skipped": sum(1 for r in results
                               if r.get("status") in ("skipped", "blocked"))}