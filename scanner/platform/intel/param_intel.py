"""Parameter intelligence engine (Phase 1).

Aggregates parameters already stored by the crawler, API discovery, and
JavaScript analysis, classifies them into security-relevant categories,
prioritises risk, persists them in ``parameter_intel``, and produces
evidence-backed findings for dangerous parameters.

The engine performs no network access and reuses existing database records;
it only derives new intelligence from data that already exists.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlsplit

from ...core.db import Database
from ..vuln import EvidenceStore

# (category, risk, compiled pattern) — first match wins.
_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("auth", "high", re.compile(
        r"(pass(word|wd)?|pwd|secret|token|jwt|session|auth|login|otp|mfa|"
        r"totp|pin|credential|api[_-]?key|access[_-]?token|refresh)", re.IGNORECASE)),
    ("authz", "high", re.compile(
        r"(role|permission|perm|privilege|admin|isadmin|scope|grant|acl|"
        r"sudo|elevate)", re.IGNORECASE)),
    ("file_path", "high", re.compile(
        r"(file|filename|filepath|path|dir|directory|folder|include|require|"
        r"page|template|load|read|download|export)", re.IGNORECASE)),
    ("redirect", "high", re.compile(
        r"(redirect|return|returnurl|return_url|next|continue|goto|targeturl|"
        r"target_url|dest|destination|callback|cb|relay|proxy|forward)", re.IGNORECASE)),
    ("upload", "high", re.compile(
        r"(upload|attachment|attach|multipart|filedata|image|avatar|photo|"
        r"document|import)", re.IGNORECASE)),
    ("sensitive", "high", re.compile(
        r"(ssn|social|credit|card|cvv|iban|account|bank|salary|dob|birth|"
        r"phone|address|email|mail|userid|user_id|username|login)", re.IGNORECASE)),
    ("user_id", "medium", re.compile(r"(user|uid|member|customer|client|owner|"
                                     r"author|creator|profile)", re.IGNORECASE)),
    ("object_id", "medium", re.compile(r"(id|uuid|guid|key|ref|reference|code|"
                                       r"slug|sku|order|invoice|doc)", re.IGNORECASE)),
    ("debug", "medium", re.compile(r"(debug|test|dev|stage|verbose|trace|"
                                   r"log|console|dump|info)", re.IGNORECASE)),
    ("search", "medium", re.compile(r"(q|query|search|filter|sort|order|by|"
                                    r"keyword|find|lookup)", re.IGNORECASE)),
]

_CATEGORY_LABEL = {
    "auth": "Authentication related",
    "authz": "Authorization related",
    "user_id": "User identifier",
    "object_id": "Object identifier",
    "file_path": "File path",
    "redirect": "Redirect",
    "upload": "Upload",
    "debug": "Debug",
    "sensitive": "Sensitive",
    "search": "Search/filter",
    "other": "Other",
}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def classify(name: str) -> tuple[str, str]:
    """Return (category, risk) for a parameter name."""
    for category, risk, pattern in _RULES:
        if pattern.search(name or ""):
            return category, risk
    return "other", "low"


def infer_datatype(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return "unknown"
    if value.lower() in ("true", "false"):
        return "boolean"
    if value.isdigit():
        return "integer"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
                    r"[0-9a-f]{12}", value, re.IGNORECASE):
        return "uuid"
    if "://" in value:
        return "url"
    if value.startswith(("{", "[")):
        return "json"
    if value.startswith("<"):
        return "xml"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        return "email"
    return "string"


def category_label(category: str) -> str:
    return _CATEGORY_LABEL.get(category, category)


class ParameterIntelligenceEngine:
    def __init__(self, db: Database, program_id: int, cfg: dict | None = None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> ParameterIntelligenceEngine:
        return cls(db, program_id, cfg)

    # -- collection ---------------------------------------------------------

    def _raw(self) -> list[dict]:
        """Collect raw parameter observations from existing records."""
        out: list[dict] = []
        crawl_urls = {u.get("id"): u for u in
                      self.db.list_crawl_urls(self.program_id, limit=5000)}
        for p in self.db.list_crawl_params(self.program_id, limit=5000):
            # list_crawl_params carries only url_id; join for endpoint/method
            # (previously always ""/GET, so form parameters vanished).
            joined = crawl_urls.get(p.get("url_id"), {})
            out.append({
                "name": p.get("name", ""), "location": p.get("location")
                or "query", "endpoint": p.get("url", "")
                or joined.get("url", ""),
                "method": p.get("method", "") or joined.get("method", "GET"),
                "value_sample": p.get("value_sample", ""),
                "source": "crawler", "crawl_url_id": p.get("url_id"),
                "web_url_id": None})
        for e in self.db.list_endpoints(self.program_id, limit=5000):
            endpoint = e.get("path", "")
            method = e.get("method", "GET")
            for name in _params_from_json(e.get("params")):
                out.append({
                    "name": name, "location": "api", "endpoint": endpoint,
                    "method": method, "value_sample": "",
                    "source": "api", "crawl_url_id": None,
                    "web_url_id": e.get("web_url_id")})
        for jf in self.db.list_js_files(self.program_id, limit=5000):
            for item in _params_from_js(jf.get("endpoints")):
                out.append({
                    "name": item.get("name", ""),
                    "location": item.get("location", "js"),
                    "endpoint": item.get("url", ""),
                    "method": item.get("method", "GET"),
                    "value_sample": "", "source": "javascript",
                    "crawl_url_id": None, "web_url_id": None})
        for u in self.db.list_crawl_urls(self.program_id, limit=5000):
            url = u.get("url", "")
            query = urlsplit(url).query
            for name, value in parse_qsl(query, keep_blank_values=True):
                out.append({
                    "name": name, "location": "query", "endpoint": url,
                    "method": u.get("method", "GET"),
                    "value_sample": value, "source": "url",
                    "crawl_url_id": u.get("id"), "web_url_id": None})
            if u.get("method", "GET").upper() == "POST":
                for name in _params_from_json(u.get("request_headers")):
                    out.append({
                        "name": name, "location": "body",
                        "endpoint": url, "method": "POST",
                        "value_sample": "", "source": "post",
                        "crawl_url_id": u.get("id"), "web_url_id": None})
        return out

    def collect(self) -> dict:
        raw = self._raw()
        seen: dict[tuple[str, str, str], dict] = {}
        for item in raw:
            name = (item.get("name") or "").strip()
            if not name or "://" in name:
                # JS miners sometimes emit bare URLs as "parameter names";
                # a real parameter name never contains a scheme separator.
                continue
            endpoint = item.get("endpoint") or ""
            location = item.get("location") or "query"
            key = (endpoint, name, location)
            category, risk = classify(name)
            datatype = infer_datatype(item.get("value_sample", ""))
            existing = seen.get(key)
            if existing is None:
                seen[key] = {**item, "name": name, "endpoint": endpoint,
                             "location": location, "category": category,
                             "risk": risk, "datatype": datatype}
            else:
                # keep the highest risk / richest datatype observed
                if _risk_rank(risk) > _risk_rank(existing["risk"]):
                    existing["risk"] = risk
                    existing["category"] = category
                if existing["datatype"] == "unknown":
                    existing["datatype"] = datatype
        for item in seen.values():
            self.db.record_parameter_intel(
                self.program_id, item["name"], item["location"],
                item["endpoint"], item.get("method", "GET"),
                item["datatype"], item["risk"], item["category"],
                item.get("source", "crawler"), item.get("value_sample", ""),
                item.get("web_url_id"), item.get("crawl_url_id"))
        stats = self.db.parameter_intel_stats(self.program_id)
        stats["collected"] = len(seen)
        return stats

    # -- findings & evidence ---------------------------------------------

    def _existing_findings(self) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for f in self.db.list_findings(limit=5000, program_id=self.program_id):
            out.add((f.get("class") or "", f.get("subdomain") or ""))
        return out

    def generate_findings(self) -> list[int]:
        store = EvidenceStore.for_program(self.db, self.program_id, self.cfg)
        existing = self._existing_findings()
        created: list[int] = []
        for p in self.db.list_parameter_intel(self.program_id, limit=5000):
            if p["risk"] != "high":
                continue
            endpoint = p["endpoint"] or p["name"]
            key = ("dangerous-parameter", endpoint)
            if key in existing:
                continue
            payload = json.dumps({
                "parameter": p["name"], "location": p["location"],
                "endpoint": endpoint, "method": p["method"],
                "category": category_label(p["category"]),
                "datatype": p["datatype"], "risk": p["risk"],
                "source": p["source"], "value_sample": p["value_sample"],
                "first_seen": p["first_seen"], "last_seen": p["last_seen"],
            }, indent=2)
            ev = store.add("parameter", data=payload.encode("utf-8"),
                           tags=["parameter", p["category"], p["risk"]],
                           metadata={"program_id": self.program_id,
                                     "parameter": p["name"]})
            ev_id = str(ev.get("id", ""))
            fid = self.db.create_finding_from_candidate(
                self.program_id,
                {"title": f"Dangerous parameter '{p['name']}' ({category_label(p['category'])})",
                 "class": "dangerous-parameter", "severity": "medium",
                 "confidence": "low", "location": endpoint},
                evidence_id=ev_id, actor="param-intel")
            existing.add(key)
            created.append(fid)
        return created

    def run(self) -> dict:
        stats = self.collect()
        findings = self.generate_findings()
        stats["findings_created"] = len(findings)
        return stats

    # -- reporting ----------------------------------------------------------

    def summary(self) -> dict:
        return {
            "stats": self.db.parameter_intel_stats(self.program_id),
            "dangerous": self.db.list_parameter_intel(
                self.program_id, risk="high", limit=1000),
        }

    def export(self, out_dir: str, fmt: str = "json") -> str:
        from pathlib import Path

        path = Path(out_dir) / f"parameters.{fmt}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.summary(), indent=2, default=str),
                        encoding="utf-8")
        return str(path)


def _params_from_json(raw) -> list[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return []
    names: list[str] = []
    if isinstance(data, dict):
        names.extend(str(k) for k in data)
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict):
                names.extend(str(k) for k in item)
    return names


def _params_from_js(raw) -> list[dict]:
    if not raw:
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except Exception:
        return []
    out: list[dict] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                out.append(item)
            elif isinstance(item, str):
                out.append({"name": item, "location": "js", "url": ""})
    return out


def _risk_rank(risk: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}.get(risk, 0)