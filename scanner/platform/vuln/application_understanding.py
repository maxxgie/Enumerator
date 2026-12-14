"""Application understanding engine.

Classifies discovered endpoints into application-function categories,
profiles each endpoint (auth requirements, authorization expectations,
sensitive-data likelihood, risk/confidence) and understands parameters
(purpose, kind, sensitivity) instead of merely extracting them.

Everything here is derived offline from records the platform already
stores (crawl URLs/forms/params, API endpoints, parameter intel).
Parameter category/risk/datatype reuse
:mod:`scanner.platform.intel.param_intel` so this layer enriches --
never duplicates -- the existing parameter intelligence.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ...core.db import Database

# NOTE: classify/infer_datatype are imported lazily inside
# understand_parameter(): param_intel imports EvidenceStore from the
# vuln package, so a top-level import here would circularly fail when
# param_intel is the first module loaded.

__all__ = [
    "CLASSIFICATION_RISK",
    "ApplicationUnderstandingEngine",
    "classify_endpoint",
    "endpoint_key",
    "profile_endpoint",
    "understand_parameter",
]

# Relative risk weight per classification (0-100), used for profile risk.
CLASSIFICATION_RISK = {
    "administration": 90,
    "password_reset": 85,
    "configuration": 85,
    "payments": 85,
    "authentication": 80,
    "file_upload": 80,
    "checkout": 80,
    "internal_api": 80,
    "invoices": 78,
    "orders": 75,
    "registration": 70,
    "profile": 70,
    "api": 62,
    "graphql": 65,
    "websocket": 60,
    "messaging": 60,
    "session": 60,
    "file_download": 55,
    "metrics": 45,
    "search": 40,
    "web_page": 40,
    "documentation": 30,
    "health": 20,
    "static_resource": 10,
}

_RETURNS_HINT = {
    "administration": "Administrative console / management data",
    "authentication": "Session establishment response",
    "registration": "Account creation result",
    "password_reset": "Reset token / confirmation flow",
    "profile": "User profile data",
    "file_upload": "Upload acknowledgement / stored file reference",
    "file_download": "File content",
    "messaging": "Messages / mailbox data",
    "search": "Search results",
    "checkout": "Order summary / payment initiation",
    "orders": "Order records",
    "invoices": "Invoice / billing records",
    "payments": "Payment status / transaction records",
    "api": "Structured API data",
    "graphql": "GraphQL data response",
    "websocket": "Realtime channel handshake / messages",
    "configuration": "Configuration values",
    "internal_api": "Internal service data",
    "health": "Service health status",
    "metrics": "Operational metrics",
    "static_resource": "Static asset content",
    "documentation": "Documentation content",
    "session": "Session state",
    "web_page": "Web page content",
}

_STATIC_EXT = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".avif",
)

# (classification, confidence, segment tokens) -- exact token match.
_SEGMENT_RULES: list[tuple[str, int, set[str]]] = [
    ("authentication", 90, {"login", "signin", "sign", "logon", "auth", "authenticate"}),
    ("registration", 90, {"register", "signup", "newaccount", "join", "createaccount"}),
    ("password_reset", 92, {"forgot", "resetpassword", "passwordreset", "recover", "reset"}),
    ("profile", 85, {"profile", "editprofile", "myaccount", "account", "settings", "preferences", "mypage"}),
    ("administration", 92, {"admin", "administrator", "administration", "backend", "console", "manage", "controlpanel"}),
    ("messaging", 85, {"message", "messages", "inbox", "mailbox", "chat", "compose", "notifications", "notification"}),
    ("search", 85, {"search", "find", "results", "lookup"}),
    ("checkout", 88, {"checkout", "cart"}),
    ("orders", 88, {"order", "orders"}),
    ("invoices", 88, {"invoice", "invoices", "billing", "receipt", "receipts"}),
    ("payments", 88, {"pay", "payment", "payments", "charge", "charges", "transaction", "transactions", "transfer", "transfers"}),
    ("file_upload", 88, {"upload", "uploads", "uploadfile", "import"}),
    ("file_download", 85, {"download", "downloads", "export", "exports"}),
    ("graphql", 95, {"graphql", "gql"}),
    ("websocket", 90, {"websocket", "websockets", "ws", "socket", "realtime"}),
    ("configuration", 85, {"config", "configuration", "configure", "setup"}),
    ("internal_api", 85, {"internal", "intranet", "rpc", "privateapi"}),
    ("health", 90, {"health", "healthz", "ping", "readiness", "liveness"}),
    ("metrics", 90, {"metrics", "prometheus", "telemetry"}),
    ("documentation", 85, {"docs", "documentation", "swagger", "openapi", "redoc", "apidocs", "help"}),
    ("session", 85, {"logout", "signout", "session", "sessions"}),
]

_AUTH_CLASSES = {"administration", "profile", "orders", "invoices", "payments",
                 "checkout", "messaging", "configuration"}
_NO_AUTH_CLASSES = {"authentication", "registration", "password_reset",
                    "health", "static_resource", "documentation"}
_SENSITIVE_CLASSES = {"administration", "payments", "invoices", "profile",
                      "authentication", "password_reset", "configuration",
                      "orders"}


def endpoint_key(url: str) -> str:
    """Query-free endpoint identity used for profiling."""
    url = url or ""
    if "://" in url:
        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    return url.split("?", 1)[0]


def _segments(path: str) -> list[str]:
    return [s.lower() for s in re.split(r"[^A-Za-z0-9]+", path or "") if s]


def classify_endpoint(url: str, method: str = "",
                      content_type: str = "",
                      param_names: list[str] | None = None) -> list[dict]:
    """Classify an endpoint into application functions.

    Returns a list of ``{classification, confidence, signals}`` sorted by
    confidence desc; multiple classifications are returned when signals
    support them. Always returns at least the generic ``web_page``.
    """
    url = url or ""
    parts = urlsplit(url) if "://" in url else urlsplit("http://x" + url)
    path = parts.path or ""
    segments = _segments(path)
    segset = set(segments)
    lower_path = path.lower()
    query_names = {k.lower() for k, _ in parse_qsl(parts.query,
                                                   keep_blank_values=True)}
    pnames = {str(p).lower() for p in (param_names or [])}
    out: list[dict] = []

    def add(cls: str, confidence: int, signal: str) -> None:
        for row in out:
            if row["classification"] == cls:
                row["confidence"] = max(row["confidence"], confidence)
                if signal not in row["signals"]:
                    row["signals"].append(signal)
                return
        out.append({"classification": cls, "confidence": confidence,
                    "signals": [signal]})

    for cls, confidence, tokens in _SEGMENT_RULES:
        hit = segset & tokens
        # 'reset' alone is weak (e.g. /resetbutton/<id> is not a password
        # reset flow); require password/forgot flavour for confidence.
        if cls == "password_reset" and hit == {"reset"}:
            if not (segset & {"password", "forgot", "recover", "user", "account"}):
                continue
        if hit:
            add(cls, confidence, f"path segment(s): {', '.join(sorted(hit))}")

    # Concatenated segment names (saveprofile, newaccount, uploadfile...).
    _SUBSTRING_RULES = [
        ("profile", 80, ("profile", "myaccount")),
        ("authentication", 80, ("login", "signin", "logon")),
        ("registration", 80, ("register", "signup", "newaccount")),
        ("administration", 82, ("admin", "backend")),
        ("file_upload", 80, ("upload",)),
        ("file_download", 78, ("download",)),
        ("checkout", 82, ("checkout",)),
        ("invoices", 82, ("invoice", "billing")),
        ("payments", 82, ("payment", "paynow")),
        ("messaging", 78, ("message", "inbox")),
        ("password_reset", 82, ("forgotpassword", "resetpassword",
                                "passwordreset")),
        ("session", 78, ("logout", "signout")),
    ]
    for cls, confidence, needles in _SUBSTRING_RULES:
        for seg in segments:
            if any(needle in seg for needle in needles):
                add(cls, confidence, f"path segment contains '{seg}'")
                break

    # API shape: /api/... prefix, versioned prefix, or JSON content type.
    if segments and segments[0] in {"api", "v1", "v2", "v3", "rest", "services"}:
        add("api", 88, f"path prefix: /{segments[0]}/")
    if "api" in segset:
        add("api", 75, "path segment: api")
    if content_type and "json" in content_type.lower():
        add("api", 70, f"content type: {content_type}")

    # Upload/download can also be signalled by parameters.
    if pnames & {"file", "filename", "attachment", "avatar", "photo",
                 "image", "document", "upload", "import"}:
        add("file_upload", 62, "file-like parameter present")
    if lower_path.endswith(_STATIC_EXT) or \
            (segset & {"static", "assets", "images", "css", "js", "media"}):
        add("static_resource", 85, "static asset path/extension")
    if pnames & {"q", "query", "search", "keyword", "keywords"} \
            or "q" in query_names:
        add("search", 60, "search parameter present")
    if (parts.scheme or "").lower() in {"ws", "wss"}:
        add("websocket", 95, f"scheme: {parts.scheme}")

    if not out:
        out.append({"classification": "web_page", "confidence": 35,
                    "signals": ["no strong application-function signals"]})
    out.sort(key=lambda r: -r["confidence"])
    return out


_PURPOSE = {
    "csrf_token": "Anti-CSRF token bound to the caller's session",
    "auth_token": "Authentication credential / session token",
    "redirect": "Post-action redirect destination (open-redirect surface)",
    "pagination": "Pagination control (page/window size)",
    "sort": "Result ordering control",
    "filter": "Result filtering criterion",
    "search_value": "Free-text search/filter value interpreted by the app",
    "amount": "Monetary amount or quantity value",
    "price": "Price value",
    "email": "Email address value",
    "username": "Account username / login identifier",
    "role": "Role / privilege tier selector",
    "permission": "Permission / capability selector",
    "filename": "Uploaded or referenced file name",
    "path": "Filesystem path or server-side resource locator (traversal surface)",
    "boolean_flag": "Boolean feature/privilege flag",
    "object_reference": "Reference to a domain object (order, invoice, document...)",
    "identifier": "User/account identifier",
    "other": "General-purpose input",
}

_PRIVILEGE_FLAG_RE = re.compile(
    r"(admin|author|staff|superuser|root|elevat|privilege|is[_-]?staff)", re.IGNORECASE)


def understand_parameter(name: str, value_sample: str = "",
                         location: str = "query",
                         input_type: str = "") -> dict:
    """Understand a single parameter: likely purpose/kind/sensitivity.

    Category, risk and datatype reuse the existing parameter-intelligence
    classifier; this layer adds purpose-level reasoning on top.
    """
    from ..intel.param_intel import classify, infer_datatype

    name = (name or "").strip()
    category, risk = classify(name)
    datatype = infer_datatype(value_sample)
    lname = name.lower()
    kind = "other"

    def m(pattern: str) -> bool:
        return re.search(pattern, lname) is not None

    if input_type and input_type.lower() == "password":
        kind = "auth_token"
    elif m(r"csrf|xsrf|authenticity_token"):
        kind = "csrf_token"
    elif m(r"access[_-]?token|refresh[_-]?token|api[_-]?key|apikey|jwt|"
           r"bearer|session(id)?|auth[_-]?token|id[_-]?token"):
        kind = "auth_token"
    elif category == "redirect" or m(r"^(redirect|return|next|continue|"
                                     r"goto|dest|destination|callback|"
                                     r"target|relay|forward)(_|$)|url$"):
        kind = "redirect"
    elif m(r"(^|_)(page|per_page|pagesize|page_size|limit|offset|start|"
           r"count)($|_)") and not lname.endswith("_id"):
        kind = "pagination"
    elif m(r"sort|order_by|orderby|ordering|direction"):
        kind = "sort"
    elif m(r"price|cost") :
        kind = "price"
    elif m(r"amount|total|balance|fee|sum|quantity|qty|count_of"):
        kind = "amount"
    elif datatype == "email" or m(r"e?mail"):
        kind = "email"
    elif m(r"^(user_?id|uid|userid|member_?id|customer_?id|owner_?id)$") \
            or (category == "user_id" and m(r"id$")):
        kind = "identifier"
    elif m(r"user(name)?|login_?name|member_?name") and not m(r"id$"):
        kind = "username"
    elif m(r"permission|perm_|acl|grant|scope|privilege|capabilit|"
           r"entitlement"):
        kind = "permission"
    elif m(r"role|group|usergroup|privilege_level|access_level|tier|plan"):
        kind = "role"
    elif m(r"file|filename|attachment|avatar|image|photo|document|upload") \
            or re.search(r"\.[a-z0-9]{2,5}$", value_sample or ""):
        kind = "filename"
    elif category == "file_path":
        kind = "path"
    elif datatype == "boolean" or m(
            r"^is_|^has_|^can_|enabled|disabled|visible|private|public|"
            r"flag|active"):
        kind = "boolean_flag"
    elif category == "search" and m(r"filter|status|state|type|category|tag"):
        kind = "filter"
    elif category == "search":
        kind = "search_value"
    elif datatype == "uuid" or category == "object_id" or m(
            r"(^|_)(id|uuid|guid|ref|reference|key|code|slug|sku)($|_)"):
        kind = "object_reference"
    elif category == "user_id":
        kind = "identifier"

    sensitivity = "low"
    if kind in {"auth_token", "email", "role", "permission"}:
        sensitivity = "high"
    elif kind in {"identifier", "object_reference", "amount", "price",
                  "username", "filename", "path"}:
        sensitivity = "medium"
    if kind == "boolean_flag" and _PRIVILEGE_FLAG_RE.search(name):
        sensitivity = "high"

    purpose = _PURPOSE.get(kind, _PURPOSE["other"])
    if kind == "boolean_flag" and _PRIVILEGE_FLAG_RE.search(name):
        purpose = ("Boolean privilege flag -- client-controlled authorization "
                   "state (mass-assignment / tampering surface)")
    if kind == "identifier":
        purpose = "User/account identifier -- ownership boundary reference"

    return {"name": name, "location": location or "query",
            "category": category, "risk": risk, "datatype": datatype,
            "kind": kind, "purpose": purpose, "sensitivity": sensitivity,
            "value_sample": (value_sample or "")[:120]}


def _understood_params(params: list) -> list[dict]:
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for p in params or []:
        if isinstance(p, dict):
            name = str(p.get("name") or "")
            vs = str(p.get("value_sample") or p.get("value") or "")
            loc = str(p.get("location") or "query")
            itype = str(p.get("type") or "")
        else:
            name, vs, loc, itype = str(p), "", "query", ""
        if not name or (name, loc) in seen:
            continue
        seen.add((name, loc))
        out.append(understand_parameter(name, vs, loc, itype))
    return out


def profile_endpoint(url: str, method: str = "GET", content_type: str = "",
                     params: list | None = None,
                     forms: list | None = None) -> dict:
    """Build a full endpoint profile dict (not yet persisted)."""
    method = (method or "GET").upper()
    key = endpoint_key(url)
    form_fields: list[dict] = []
    for form in forms or []:
        for field in form.get("fields") or []:
            if isinstance(field, dict) and field.get("name"):
                form_fields.append({**field, "location": "form"})
    # Path identifiers (/orders/41, /users/<uuid>) are object references
    # even though they never appear as query/form parameters.
    raw_params = list(params or [])
    known_path_ids = {(p.get("location"), p.get("value_sample"))
                      for p in raw_params if isinstance(p, dict)}
    path_segments = _segments(urlsplit(key).path if "://" in key else key)
    for index, seg in enumerate(path_segments):
        # A leading numeric segment on a multi-segment path is usually an
        # instance/tenant prefix (e.g. Gruyere /<instance>/saveprofile),
        # not the addressed object.
        if index == 0 and len(path_segments) > 1:
            continue
        if re.fullmatch(r"\d+", seg) or re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", seg):
            if ("path", seg) not in known_path_ids:
                raw_params.append({"name": "id", "value_sample": seg,
                                   "location": "path"})
    understood = _understood_params(raw_params + form_fields)
    classifications = classify_endpoint(
        url, method, content_type, [p["name"] for p in understood])
    classes = [c["classification"] for c in classifications]
    class_set = set(classes)
    segments = set(_segments(urlsplit(key).path if "://" in key
                             else key))

    rationale: list[str] = []
    for c in classifications:
        rationale.append(
            f"classified {c['classification']} (confidence "
            f"{c['confidence']}): {'; '.join(c['signals'])}")

    # Authentication expectation.
    has_password_field = any(
        (f.get("type") or "").lower() == "password" for f in form_fields)
    if has_password_field and "authentication" not in class_set:
        auth_required = "yes"
        rationale.append(
            "form carries a password field outside a login flow "
            "(credential-change/profile context implies a session)")
    elif class_set & _AUTH_CLASSES or segments & {"dashboard", "console",
                                                 "account", "settings"}:
        auth_required = "yes"
        rationale.append(
            "endpoint class/path implies an authenticated session is "
            "required")
    elif classes and classes[0] in _NO_AUTH_CLASSES \
            and not (class_set & _AUTH_CLASSES):
        auth_required = "no"
        rationale.append(
            f"primary class {classes[0]} is normally reachable without a "
            "session")
    else:
        auth_required = "unknown"
        rationale.append("authentication requirement not determinable "
                         "from discovery data alone")

    identifier_params = [p for p in understood
                         if p["kind"] in {"identifier", "object_reference"}]
    authorization_expected = bool(
        class_set & _AUTH_CLASSES or identifier_params
        or (segments & {"admin", "dashboard", "console"}))
    if authorization_expected:
        rationale.append(
            "authorization (ownership/role) checks should exist here"
            + (f" -- identifier parameters present: "
               f"{', '.join(p['name'] for p in identifier_params[:4])}"
               if identifier_params else ""))

    sensitive_params = [p for p in understood
                        if p["sensitivity"] == "high"
                        or p["category"] in {"auth", "sensitive", "authz"}]
    if class_set & _SENSITIVE_CLASSES or sensitive_params:
        sensitive_data = "likely"
    elif class_set & {"api", "orders", "messaging", "file_upload"} \
            or identifier_params:
        sensitive_data = "possible"
    else:
        sensitive_data = "unlikely"
    rationale.append(f"sensitive data likelihood: {sensitive_data}")

    # Risk: strongest classification weight blended with parameter risk.
    score = max((CLASSIFICATION_RISK.get(c, 40) for c in classes),
                default=40)
    if any(p["risk"] == "high" for p in understood):
        score += 8
    if identifier_params and class_set & {"api", "administration",
                                          "orders", "invoices", "payments"}:
        score += 10
    if sensitive_params and auth_required == "unknown":
        score += 6
    score = max(0, min(100, score))
    risk = ("critical" if score >= 90 else "high" if score >= 70
            else "medium" if score >= 45 else "low")

    confidence = max((c["confidence"] for c in classifications), default=35)
    if form_fields:
        confidence = min(98, confidence + 3)
    if understood:
        confidence = min(98, confidence + 2)
    confidence = max(5, min(98, confidence))

    primary = classes[0] if classes else "web_page"
    return {"url": key, "method": method, "classifications": classes,
            "classification_detail": classifications,
            "auth_required": auth_required,
            "authorization_expected": authorization_expected,
            "sensitive_data": sensitive_data,
            "params": understood,
            "returns_hint": _RETURNS_HINT.get(primary, ""),
            "risk": risk, "risk_score": score,
            "confidence": confidence, "rationale": rationale,
            "source": "crawl"}


class ApplicationUnderstandingEngine:
    """Builds and stores endpoint profiles from existing crawl/API data."""

    def __init__(self, db: Database, program_id: int,
                 cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> ApplicationUnderstandingEngine:
        return cls(db, program_id, cfg)

    def _services_for_host(self, host: str) -> list[dict]:
        """Discovered network services for a host (port discovery)."""
        if not host:
            return []
        try:
            return self.db.list_network_services(
                self.program_id, host, limit=200)
        except Exception:
            return []

    def _gather(self, limit: int) -> dict[tuple[str, str], dict]:
        """Merge (url, method) -> raw observation from all stored sources."""
        merged: dict[tuple[str, str], dict] = {}

        def bucket(url: str, method: str) -> dict:
            key = (endpoint_key(url), (method or "GET").upper())
            return merged.setdefault(key, {
                "url": url, "method": method or "GET", "content_type": "",
                "params": [], "forms": [], "source": "crawl"})

        urls = self.db.list_crawl_urls(self.program_id, limit=limit)
        url_by_id = {u.get("id"): u for u in urls}
        for row in urls:
            b = bucket(row.get("url", ""), row.get("method", "GET"))
            b["content_type"] = row.get("content_type") or ""
            for name, value in parse_qsl(urlsplit(row.get("url", "")).query,
                                         keep_blank_values=True):
                b["params"].append({"name": name, "value_sample": value,
                                    "location": "query"})
        try:
            for p in self.db.list_crawl_params(self.program_id, limit=limit):
                src = url_by_id.get(p.get("url_id"))
                if not src:
                    continue
                b = bucket(src.get("url", ""), src.get("method", "GET"))
                b["params"].append({
                    "name": p.get("name", ""),
                    "value_sample": p.get("value_sample", ""),
                    "location": p.get("location") or "query"})
        except Exception:
            pass
        try:
            for form in self.db.list_crawl_forms(self.program_id,
                                                 limit=limit):
                src = url_by_id.get(form.get("url_id"))
                action = form.get("action") or (src or {}).get("url", "")
                if not action:
                    continue
                b = bucket(action, form.get("method", "GET"))
                b["forms"].append(form)
                b["source"] = "crawl_form"
        except Exception:
            pass
        try:
            for ep in self.db.list_endpoints(self.program_id, limit=limit):
                path = ep.get("path", "")
                b = bucket(path, ep.get("method", "GET"))
                b["source"] = "api"
                for item in ep.get("params") or []:
                    if isinstance(item, dict):
                        b["params"].append({
                            "name": item.get("name", ""),
                            "value_sample": item.get("value_sample", ""),
                            "location": item.get("location") or "api"})
                    elif item:
                        b["params"].append({"name": str(item),
                                            "location": "api"})
        except Exception:
            pass
        try:
            by_host: dict[str, list[dict]] = {}
            for row in self.db.list_network_services(
                    self.program_id, limit=limit):
                by_host.setdefault(row.get("asset_value", ""),
                                   []).append(row)
            for b in merged.values():
                host = urlsplit(b["url"]).hostname or ""
                if host in by_host:
                    b["services"] = by_host[host]
        except Exception:
            pass
        return merged

    def build_profiles(self, limit: int = 2000) -> dict:
        """Profile every discovered endpoint and persist the profiles."""
        merged = self._gather(limit)
        by_classification: dict[str, int] = {}
        by_risk: dict[str, int] = {}
        built = 0
        for obs in merged.values():
            profile = profile_endpoint(
                obs["url"], obs["method"], obs["content_type"],
                obs["params"], obs["forms"])
            profile["source"] = obs["source"]
            profile["services"] = obs.get("services") or []
            self.db.upsert_endpoint_profile(self.program_id, profile["url"],
                                            profile["method"], profile)
            built += 1
            by_risk[profile["risk"]] = by_risk.get(profile["risk"], 0) + 1
            for cls in profile["classifications"]:
                by_classification[cls] = by_classification.get(cls, 0) + 1
        return {"built": built, "by_classification": by_classification,
                "by_risk": by_risk}

    def profile_for_url(self, url: str, method: str = "GET",
                        persist: bool = True) -> dict:
        """Stored profile for a URL, computing (and storing) it if absent."""
        key = endpoint_key(url)
        stored = self.db.get_endpoint_profile(self.program_id, key, method)
        if stored:
            stored["services"] = self._services_for_host(
                urlsplit(url).hostname or "")
            return stored
        profile = profile_endpoint(url, method)
        profile["services"] = self._services_for_host(
            urlsplit(url).hostname or "")
        if persist:
            pid = self.db.upsert_endpoint_profile(
                self.program_id, profile["url"], profile["method"], profile)
            profile["id"] = pid
        return profile

    def auth_observations(self, limit: int = 2000) -> list[dict]:
        """Authentication/session reasoning from stored crawl data.

        Determines which auth workflows exist, how sessions/tokens appear
        to be handled, and which workflow pieces are missing.
        """
        profiles = self.db.list_endpoint_profiles(self.program_id,
                                                  limit=limit)
        classes_present = {c for p in profiles
                           for c in p.get("classifications") or []}
        observations: list[dict] = []

        def obs(topic: str, observation: str, evidence: str,
                confidence: int = 70) -> None:
            observations.append({"topic": topic,
                                 "observation": observation,
                                 "evidence": evidence,
                                 "confidence": confidence})

        flow_map = {
            "authentication": ("login workflow", "authentication endpoint(s) discovered"),
            "registration": ("registration workflow", "registration endpoint(s) discovered"),
            "password_reset": ("password reset workflow", "password-reset endpoint(s) discovered"),
            "session": ("logout/session workflow", "logout/session endpoint(s) discovered"),
        }
        for cls, (label, text) in flow_map.items():
            if cls in classes_present:
                examples = [p["url"] for p in profiles
                            if cls in (p.get("classifications") or [])][:3]
                obs(label, text, ", ".join(examples))
            else:
                obs(label, f"no {label} endpoint discovered", "not observed",
                    confidence=45)

        if "authentication" in classes_present and \
                "password_reset" not in classes_present:
            obs("password reset workflow",
                "login exists but no password-reset workflow was discovered; "
                "recovery may be absent or undiscovered",
                "classification gap", confidence=55)
        if "authentication" in classes_present and \
                "session" not in classes_present:
            obs("logout/session workflow",
                "login exists but no logout endpoint was discovered; "
                "session invalidation on logout is unverified",
                "classification gap", confidence=55)

        # Session/token handling from observed Set-Cookie headers and params.
        cookie_names: set[str] = set()
        samesite_seen = False
        try:
            for row in self.db.list_crawl_urls(self.program_id, limit=500):
                headers = row.get("response_headers") or {}
                for key, value in headers.items():
                    if str(key).lower() == "set-cookie":
                        for piece in str(value).split(","):
                            name = piece.split("=", 1)[0].strip().split(";")[0]
                            if name and " " not in name:
                                cookie_names.add(name)
                        if "samesite" in str(value).lower():
                            samesite_seen = True
        except Exception:
            pass
        if cookie_names:
            obs("session handling",
                f"session cookies observed: {', '.join(sorted(cookie_names)[:6])}; "
                f"SameSite attribute {'present' if samesite_seen else 'not observed'}",
                "Set-Cookie headers from crawl", confidence=65)

        token_params = [p for prof in profiles for p in prof.get("params") or []
                        if p.get("kind") in {"auth_token", "csrf_token"}]
        if token_params:
            kinds = sorted({p["kind"] for p in token_params})
            obs("token handling",
                f"token-like parameters observed ({', '.join(kinds)}); "
                "check binding to session and rotation on authentication",
                ", ".join(sorted({p['name'] for p in token_params})[:5]),
                confidence=60)

        mfa_params = [p for prof in profiles for p in prof.get("params") or []
                      if re.search(r"otp|totp|mfa|two[_-]?factor|2fa",
                                   p.get("name") or "", re.IGNORECASE)]
        if "authentication" in classes_present:
            if mfa_params:
                obs("multi-factor authentication",
                    "MFA/OTP parameters observed on authentication flows",
                    ", ".join(sorted({p['name'] for p in mfa_params})[:5]),
                    confidence=70)
            else:
                obs("multi-factor authentication",
                    "no MFA/OTP parameters observed; second-factor "
                    "enforcement unverified",
                    "not observed", confidence=50)
        return observations
