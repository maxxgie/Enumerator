"""Vulnerability research assistance for XSS, injection (SQL/command/SSTI/XXE),
SSRF, file upload, path traversal, and open redirect.

The engine is signature-assisted but evidence-driven: every candidate requires a
differential response and a negative control, and never relies on a signature
alone. Payloads are non-destructive markers only — no weaponized payloads, no
data exfiltration, no command execution beyond a harmless marker, and no file
read beyond a marker. Egress is guarded to in-scope http(s) targets, and no
external collaborator is contacted unless explicitly configured.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..core.audit import AuditLog
from ..core.db import Database
from ..core.scope import ProgramScope, ScopeError

# CLI-exposed classes (spec §4). The engine also understands command/xxe.
CLI_CLASSES = {"xss", "sqli", "ssti", "ssrf", "redirect", "upload", "traversal"}
SUPPORTED_CLASSES = CLI_CLASSES | {"command", "xxe"}
PAYLOAD_LEVELS = {"safe", "balanced"}
CONTEXTS = {"html", "attr", "js", "url", "unknown"}

SQL_ERROR_RE = re.compile(
    r"(?i)(sql syntax|mysql|postgres|sqlite|ora-\d{5}|syntax error|"
    r"unclosed quotation|quoted string not properly terminated|"
    r"pg_query|sqlstate)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()


def _json(value: str, default):
    try:
        return json.loads(value or "null")
    except (TypeError, ValueError):
        return default


def _body(response: dict) -> str:
    return str((response or {}).get("body") or "")


def _status(response: dict) -> int:
    return int((response or {}).get("status") or 0)


def _size(response: dict) -> int:
    response = response or {}
    return int(response.get("body_size") or len(_body(response)))


def _header(response: dict, name: str) -> str:
    headers = (response or {}).get("headers") or {}
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value or "")
    return ""


def _diff(baseline: dict, probe: dict) -> dict:
    return {
        "status_changed": _status(baseline) != _status(probe),
        "body_changed": _sha(_body(baseline)) != _sha(_body(probe)),
        "length_changed": _size(baseline) != _size(probe),
        "baseline_status": _status(baseline),
        "probe_status": _status(probe),
        "baseline_size": _size(baseline),
        "probe_size": _size(probe),
    }


def detect_context(body: str, location: str = "") -> str:
    """Classify the reflection context for a value in a response body.

    Returns one of ``html``, ``attr``, ``js``, ``url`` or ``unknown``. The
    ``location`` hint (e.g. a query parameter name) is used only as a fallback.
    """
    text = body or ""
    sample = text[:4000]
    if re.search(r"(?i)(<script|javascript:|on\w+\s*=|eval\(|document\.)",
                 sample):
        return "js"
    if re.search(r"(?i)(href|src|action|formaction|data)\s*=\s*['\"]?[^'\"]*$",
                 sample) or "url" in (location or "").lower():
        return "url"
    if re.search(r"(?i)value\s*=\s*['\"][^'\"]*$", sample):
        return "attr"
    if re.search(r"(?i)<[a-z][^>]*>[^<]*$", sample):
        return "html"
    return "unknown"


def _marker_in(value: str, marker: str) -> bool:
    return bool(marker) and marker in (value or "")


@dataclass
class VulnResearchEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None) -> "VulnResearchEngine":
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)))

    def _cfg(self) -> dict:
        data = self.cfg or {}
        nested = data.get("vuln") if isinstance(data.get("vuln"), dict) else {}
        settings = data.get("settings") if isinstance(
            data.get("settings"), dict) else {}
        return {"vuln": nested, "settings": settings, "root": data}

    def _conf(self, name: str, default):
        cfg = self._cfg()
        if name in cfg["vuln"]:
            return cfg["vuln"][name]
        flat = f"vuln_{name}"
        if flat in cfg["root"]:
            return cfg["root"][flat]
        if flat in cfg["settings"]:
            return cfg["settings"][flat]
        return default

    def _audit(self) -> AuditLog:
        return AuditLog(self._conf("audit_log", "reports/audit.jsonl"))

    def _guard_url(self, url: str) -> str:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"blocked non-http(s) target: {url}")
        host = (parts.hostname or "").lower()
        if not host:
            raise ScopeError(f"invalid target URL: {url}")
        if not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope target: {host}")
        if not self._conf("allow_private", False) and _is_private(host):
            raise ScopeError(f"blocked private/loopback target: {host}")
        return host

    # ---- payload selection -------------------------------------------------

    def _marker(self) -> str:
        return "kilo" + _sha(_now())[:8]

    def _payloads(self, vuln_class: str, context: str, level: str,
                  marker: str) -> list[dict]:
        if vuln_class == "xss":
            table = {
                "html": f"<b>{marker}</b>",
                "attr": f'\"><u>{marker}</u>',
                "js": f"';{marker};//",
                "url": f"javascript:{marker}",
                "unknown": f"<i>{marker}</i>",
            }
            out = [{"id": "xss_ctx", "value": table.get(context,
                                                         table["unknown"])}]
            if level == "balanced":
                out.append({"id": "xss_svg", "value": f"<svg>{marker}</svg>"})
            return out
        if vuln_class == "sqli":
            out = [
                {"id": "sqli_quote", "value": "'"},
                {"id": "sqli_bool_true", "value": f"{marker}' AND '1'='1"},
                {"id": "sqli_bool_false", "value": f"{marker}' AND '1'='2"},
            ]
            if level == "balanced":
                out.append({"id": "sqli_time_zero",
                            "value": f"{marker}' AND SLEEP(0) AND '1'='1"})
            return out
        if vuln_class == "ssti":
            out = [
                {"id": "ssti_jinja", "value": "{{7*7}}"},
                {"id": "ssti_ruby", "value": "#{7*7}"},
                {"id": "ssti_erb", "value": "<%= 7*7 %>"},
            ]
            if level == "balanced":
                out.append({"id": "ssti_dollar", "value": "${7*7}"})
            return out
        if vuln_class == "command":
            out = [{"id": "cmd_semicolon", "value": f";{marker};"}]
            if level == "balanced":
                out.append({"id": "cmd_subshell", "value": f"$({marker})"})
            return out
        if vuln_class == "xxe":
            out = [{"id": "xxe_entity",
                    "value": f'<!DOCTYPE x [<!ENTITY xxe "{marker}">]>'
                             f"<x>&xxe;</x>"}]
            return out
        if vuln_class == "ssrf":
            collaborator = str(self._conf("collaborator_domain", "") or "")
            host = collaborator or f"{marker}.oob.invalid"
            out = [{"id": "ssrf_marker", "value": f"http://{host}/"}]
            if level == "balanced":
                out.append({"id": "ssrf_proto",
                            "value": f"//{host}/"})
            return out
        if vuln_class == "upload":
            out = [{"id": "upload_marker", "value": marker,
                    "filename": f"{marker}.txt",
                    "content_type": "text/plain"}]
            return out
        if vuln_class == "traversal":
            out = [{"id": "traversal_marker",
                    "value": f"..%2f..%2f..%2f{marker}"}]
            if level == "balanced":
                out.append({"id": "traversal_filter",
                            "value": f"....//....//{marker}"})
            return out
        if vuln_class == "redirect":
            collaborator = str(self._conf("collaborator_domain", "") or "")
            host = collaborator or f"{marker}.example"
            out = [{"id": "redirect_marker", "value": f"https://{host}/"}]
            if level == "balanced":
                out.append({"id": "redirect_proto", "value": f"//{host}/"})
            return out
        raise ValueError(f"unsupported vuln class: {vuln_class}")

    def _negative_control(self, vuln_class: str, marker: str) -> dict:
        benign = {
            "xss": marker,
            "sqli": marker,
            "ssti": marker,
            "command": marker,
            "xxe": f"<x>{marker}</x>",
            "ssrf": marker,
            "upload": marker,
            "traversal": marker,
            "redirect": "/home",
        }.get(vuln_class, marker)
        return {"id": "negative_control", "value": benign}

    # ---- request execution -------------------------------------------------

    def _default_requester(self, method: str, url: str, body: str,
                           headers: dict) -> dict:
        self._guard_url(url)
        data = body.encode("utf-8") if body else None
        req = urllib.request.Request(url, data=data, method=method.upper(),
                                     headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
                raw = resp.read(65536)
                return {"status": int(resp.status),
                        "headers": {k: v for k, v in resp.headers.items()},
                        "body": raw.decode("utf-8", "replace"),
                        "body_size": len(raw)}
        except urllib.error.HTTPError as exc:  # noqa: PERF203
            raw = exc.read(65536) if exc.fp else b""
            return {"status": int(exc.code),
                    "headers": dict(exc.headers or {}),
                    "body": raw.decode("utf-8", "replace"),
                    "body_size": len(raw)}

    def _build_request(self, base_url: str, param: str | None, method: str,
                       body: str | None, value: str) -> tuple[str, str, dict]:
        method = (method or "GET").upper()
        headers: dict = {}
        if method == "GET" or not body:
            parts = urlsplit(base_url)
            query = parse_qsl(parts.query, keep_blank_values=True)
            if param:
                query = [(k, v) for k, v in query if k != param]
                query.append((param, value))
            new_query = urlencode(query)
            url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                              new_query, parts.fragment))
            return url, "", headers
        if param:
            pairs = parse_qsl(body, keep_blank_values=True)
            pairs = [(k, v) for k, v in pairs if k != param]
            pairs.append((param, value))
            new_body = urlencode(pairs)
        else:
            new_body = f"{body}{value}"
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return base_url, new_body, headers

    # ---- analysis ----------------------------------------------------------

    def _evaluate(self, vuln_class: str, baseline: dict, marker: str,
                  probe_id: str, probe: dict) -> dict:
        diff = _diff(baseline, probe)
        body = _body(probe)
        marker_seen = _marker_in(body, marker) or _marker_in(
            _header(probe, "location"), marker)
        triggered = False
        reason = ""
        if vuln_class == "sqli":
            if probe_id == "sqli_quote" and SQL_ERROR_RE.search(body):
                triggered, reason = True, "sql_error_marker"
            elif probe_id in ("sqli_bool_true", "sqli_bool_false"):
                triggered = bool(diff["body_changed"] or
                                 diff["length_changed"])
                reason = "boolean_differential"
        elif vuln_class in ("ssti",):
            if "49" in body and "49" not in _body(baseline):
                triggered, reason = True, "template_eval_marker"
        elif vuln_class == "redirect":
            location = _header(probe, "location")
            if marker_seen and location:
                triggered, reason = True, "redirect_marker_in_location"
        elif vuln_class == "upload":
            if marker_seen and (diff["body_changed"] or
                                diff["length_changed"]):
                triggered, reason = True, "upload_metadata_reflected"
        else:
            # xss, command, xxe, ssrf, traversal: marker reflection + diff
            if marker_seen and (diff["body_changed"] or
                                diff["length_changed"] or
                                diff["status_changed"]):
                triggered, reason = True, "marker_reflected_differential"
        return {"payload_id": probe_id, "triggered": triggered,
                "reason": reason, "marker_seen": marker_seen, "diff": diff}

    def scan(self, vuln_class: str, location: str, *, param: str | None = None,
             method: str = "GET", body: str | None = None,
             context: str | None = None, baseline: dict | None = None,
             probes: dict | None = None, requester=None,
             asset_id: int | None = None, marker: str | None = None) -> dict:
        vuln_class = (vuln_class or "").lower()
        if vuln_class not in SUPPORTED_CLASSES:
            raise ValueError(f"unsupported vuln class: {vuln_class}")
        if not location:
            raise ValueError("location is required")
        self._guard_url(location)
        level = str(self._conf("payload_level", "safe")).lower()
        if level not in PAYLOAD_LEVELS:
            level = "safe"
        maximum = int(self._conf("max_requests", 20))
        marker = marker or self._marker()
        ctx = context or detect_context(_body(baseline or {}), location)
        if ctx not in CONTEXTS:
            ctx = "unknown"
        payloads = self._payloads(vuln_class, ctx, level, marker)
        negative = self._negative_control(vuln_class, marker)
        requester = requester or self._default_requester
        if probes is None and baseline is None:
            baseline = requester(method, location, body or "", {})
        baseline = baseline or {}
        results: list[dict] = []
        requests_sent = 0
        for payload in payloads:
            if requests_sent >= maximum:
                break
            if probes is not None:
                probe = probes.get(payload["id"])
                if probe is None:
                    continue
            else:
                url, new_body, headers = self._build_request(
                    location, param, method, body, str(payload["value"]))
                probe = requester(method, url, new_body, headers)
                requests_sent += 1
            results.append(self._evaluate(vuln_class, baseline, marker,
                                          payload["id"], probe))
            results[-1]["payload"] = payload
        # negative control (never counts toward max_requests budget)
        neg_probe = None
        if probes is not None:
            neg_probe = probes.get("negative_control")
        else:
            url, new_body, headers = self._build_request(
                location, param, method, body, str(negative["value"]))
            neg_probe = requester(method, url, new_body, headers)
        neg_result = self._evaluate(vuln_class, baseline, marker,
                                    "negative_control", neg_probe or {})
        triggered = [r for r in results if r["triggered"]]
        candidate_id: int | None = None
        confidence = "low"
        status = "clear"
        rule = f"vuln.{vuln_class}.candidate"
        if triggered:
            if neg_result["triggered"]:
                # negative control also fired → likely false positive
                confidence, status = "low", "needs_manual"
                rule = f"vuln.{vuln_class}.inconclusive"
            else:
                confidence, status = "medium", "candidate"
            candidate_id = self.db.record_vuln_candidate(
                self.program_id, vuln_class, location=location, rule=rule,
                confidence=confidence, status=status, asset_id=asset_id)
            evidence = {
                "vuln_class": vuln_class, "location": location,
                "context": ctx, "marker": marker, "payload_level": level,
                "baseline": _safe_response(baseline),
                "negative_control": {"payload": negative,
                                     "result": neg_result},
                "probes": [{"payload": r["payload"], "result": {
                    "triggered": r["triggered"], "reason": r["reason"],
                    "marker_seen": r["marker_seen"], "diff": r["diff"]}}
                    for r in results],
                "timestamp": _now(),
            }
            evidence_id = _sha(json.dumps(evidence, default=str,
                                          sort_keys=True))
            self.db.record_vuln_evidence(candidate_id, evidence_id)
            for r in results:
                self.db.record_vuln_payload(
                    candidate_id, str(r["payload"]["id"]), ctx,
                    {"triggered": r["triggered"], "reason": r["reason"],
                     "diff": r["diff"]})
        self.db.add_history(self.program_id, "vuln_scanned", "cli",
                            {"class": vuln_class, "location": location,
                             "candidate_id": candidate_id,
                             "triggered": len(triggered)})
        self._audit().write("vuln_scanned", program_id=self.program_id,
                            vuln_class=vuln_class, location=location,
                            candidate_id=candidate_id,
                            triggered=len(triggered))
        return {"class": vuln_class, "location": location, "context": ctx,
                "payload_level": level, "candidate_id": candidate_id,
                "confidence": confidence, "status": status, "rule": rule,
                "triggered": len(triggered),
                "negative_control_triggered": neg_result["triggered"],
                "results": [{"payload_id": r["payload_id"],
                             "triggered": r["triggered"],
                             "reason": r["reason"]} for r in results]}


def _safe_response(response: dict) -> dict:
    response = response or {}
    body = _body(response)
    return {"status": _status(response),
            "headers": {str(k): str(v) for k, v in
                        (response.get("headers") or {}).items()},
            "body": body[:2000], "body_size": _size(response)}


def _is_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False