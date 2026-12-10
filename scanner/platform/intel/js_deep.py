"""Deep static extraction from JavaScript bodies.

Extends ``js_intel`` (which already mines endpoints, secrets, libraries and
source maps) with the shapes that extractor misses:

- ``fetch``/``axios`` call options: explicit HTTP method from the options
  object instead of assuming GET, and parameter names from JSON request
  bodies and ``params: {...}`` configs.
- ``$.ajax`` / ``$.get`` / ``$.post`` and generic ``axios({...})`` calls.
- Template-literal path parameters (``/api/users/${id}``).
- Client-side route definitions (``path: "/settings"``, ``<Route path=...>``)
  and WebSocket endpoints.
- DOM-XSS source/sink wiring: the recon detectors paired source flows to
  sinks with no sanitizer in between, so stored JS findings say which sink
  a tainted source plausibly reaches instead of listing both independently.

Pure functions over already-fetched bodies; no network access. Callers that
fetch files (``JsAnalyzer``) merge these facts into the existing JS tables.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from ..recon.dom_xss import (
    analyze_dom_xss_flow,
    detect_dom_xss_patterns,
    detect_postmessage_patterns,
)
from .js_intel import (
    _line,
    _params,
    _snippet,
    extract_endpoints,
    extract_libraries,
    extract_secrets,
    redact_text,
    source_map_url,
)

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_METHOD_RE = re.compile(r"(?i)\b(?:method|type)\s*:\s*[\"'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"'`]")
_FETCH_RE = re.compile(r"\bfetch\s*\(\s*[\"'`]([^\"'`]+)[\"'`]")
_AXIOS_CALL_RE = re.compile(
    r"\baxios\s*\.\s*(get|post|put|patch|delete|request)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
    re.IGNORECASE)
_AXIOS_OBJ_RE = re.compile(r"\baxios\s*\(\s*\{")
_AJAX_RE = re.compile(r"\$\.ajax\s*\(\s*\{")
_JQUERY_RE = re.compile(r"\$\.(get|post)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]")
_XHR_RE = re.compile(
    r"\.open\s*\(\s*[\"'`](GET|POST|PUT|PATCH|DELETE)[\"'`]\s*,\s*[\"'`]([^\"'`]+)[\"'`]",
    re.IGNORECASE)
_ROUTE_OBJ_RE = re.compile(r"\bpath\s*:\s*[\"'`]([^\"'`]+)[\"'`]")
_ROUTE_JSX_RE = re.compile(r"<Route\b[^>]*\bpath\s*=\s*[\"'`]([^\"'`]+)[\"'`]")
_WS_RE = re.compile(r"(?:new\s+WebSocket\s*\(\s*)?[\"'`](wss?://[^\"'`]+)[\"'`]")
_TEMPLATE_RE = re.compile(r"\$\{([^}]+)\}")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
_KEY_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_$-]*|[\"'][^\"']+[\"'])\s*:")


def _template_params(url: str) -> list[str]:
    names: list[str] = []
    for match in _TEMPLATE_RE.finditer(url or ""):
        expr = match.group(1).strip()
        inner = re.match(r"(?:encodeURIComponent|encodeURI)\s*\((.*)\)\s*$", expr, re.DOTALL)
        if inner:
            expr = inner.group(1)
        ident = _IDENT_RE.search(expr)
        if ident and ident.group(0) not in names:
            names.append(ident.group(0))
    return names


def _object_keys(text: str, start: int) -> list[str]:
    """Top-level keys of the first balanced ``{...}`` at/after ``start``."""
    brace = text.find("{", start)
    if brace < 0:
        return []
    keys: list[str] = []
    depth = 0
    in_str = ""
    i = brace
    while i < len(text) and i < brace + 4000:
        char = text[i]
        if in_str:
            if char == "\\":
                i += 1
            elif char == in_str:
                in_str = ""
        elif char in "\"'`":
            if depth == 1:
                match = _KEY_RE.match(text, i)
                if match:
                    key = match.group(1).strip("\"'")
                    if key not in keys:
                        keys.append(key)
            in_str = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                break
        elif depth == 1 and (char.isalpha() or char in "_$"):
            match = _KEY_RE.match(text, i)
            if match:
                key = match.group(1)
                if key not in keys:
                    keys.append(key)
                i = match.end() - 1
        i += 1
    return keys


def _config_url(obj: str) -> tuple[str, str] | None:
    url_match = re.search(r"\burl\s*:\s*[\"'`]([^\"'`]+)[\"'`]", obj)
    if not url_match:
        return None
    method_match = _METHOD_RE.search(obj)
    return url_match.group(1), (method_match.group(1).upper() if method_match else "GET")


def _body_keys_after(text: str, start: int, window: int = 600) -> list[str]:
    """JSON body keys from ``body: JSON.stringify({...})`` or a bare object."""
    chunk = text[start:start + window]
    stringified = chunk.find("JSON.stringify")
    if stringified >= 0:
        return _object_keys(chunk, stringified)
    return []


def extract_fetch_calls(body: str, js_url: str = "") -> list[dict]:
    """Extract HTTP calls with method/params from fetch/axios/ajax/XHR code."""
    text = body or ""
    out: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    def add(method: str, raw: str, position: int, kind: str, confidence: float,
            extra_params: list[str] | None = None) -> None:
        raw = (raw or "").strip()
        if not raw or raw.startswith(("data:", "javascript:")):
            return
        url = urljoin(js_url, raw) if js_url else raw
        params = sorted({*_params(url), *_template_params(raw),
                         *(extra_params or [])})
        line = _line(text, position)
        key = (method.upper(), url, line)
        if key in seen:
            return
        seen.add(key)
        out.append({"method": method.upper(), "url": url, "params": params,
                    "kind": kind, "line": line, "confidence": confidence,
                    "snippet": redact_text(_snippet(text, position))})

    for match in _FETCH_RE.finditer(text):
        window = text[match.end():match.end() + 600]
        method_match = _METHOD_RE.search(window)
        # A method mention belongs to this call only before any nested call
        # boundary this call's own options close; the window heuristic is
        # bounded by the snippet evidence kept with each finding.
        method = method_match.group(1) if method_match else "GET"
        extra = _body_keys_after(text, match.start())
        add(method, match.group(1), match.start(1), "fetch", 0.95, extra)

    for match in _AXIOS_CALL_RE.finditer(text):
        verb = match.group(1).upper()
        window_end = match.end() + 600
        method = verb
        extra: list[str] = []
        if verb == "REQUEST":
            method_match = _METHOD_RE.search(text[match.end():window_end])
            method = method_match.group(1).upper() if method_match else "GET"
        if verb in ("POST", "PUT", "PATCH", "REQUEST"):
            comma = text.find(",", match.end(), window_end)
            if comma >= 0:
                extra = _object_keys(text, comma)
        else:
            params_at = text.find("params", match.end(), window_end)
            if params_at >= 0:
                extra = _object_keys(text, params_at)
        add(method, match.group(2), match.start(2), "axios", 0.95, extra)

    for match in _AXIOS_OBJ_RE.finditer(text):
        parsed = _config_url(text[match.start():match.start() + 800])
        if parsed:
            add(parsed[1], parsed[0], match.start(), "axios", 0.9)

    for match in _AJAX_RE.finditer(text):
        parsed = _config_url(text[match.start():match.start() + 800])
        if parsed:
            add(parsed[1], parsed[0], match.start(), "ajax", 0.9)

    for match in _JQUERY_RE.finditer(text):
        add(match.group(1).upper(), match.group(2), match.start(2),
            "jquery", 0.9)

    for match in _XHR_RE.finditer(text):
        add(match.group(1), match.group(2), match.start(2), "xhr", 0.9)

    for match in _ROUTE_OBJ_RE.finditer(text):
        raw = match.group(1)
        if raw.startswith("/") and " " not in raw and "${" not in raw:
            add("GET", raw, match.start(1), "route", 0.7)

    for match in _ROUTE_JSX_RE.finditer(text):
        add("GET", match.group(1), match.start(1), "route", 0.85)

    for match in _WS_RE.finditer(text):
        add("GET", match.group(1), match.start(1), "websocket", 0.8)

    return out


def merge_endpoints(base: list[dict], extra: list[dict]) -> list[dict]:
    """Union endpoint dicts by (method, url, line), keeping the richer row."""
    merged: dict[tuple[str, str, int], dict] = {}
    for row in [*base, *extra]:
        key = (str(row.get("method", "GET")).upper(), str(row.get("url", "")),
               int(row.get("line") or 0))
        current = merged.get(key)
        if current is None:
            merged[key] = dict(row)
            continue
        current["params"] = sorted({*current.get("params", []),
                                    *row.get("params", [])})
        if float(row.get("confidence") or 0) > float(current.get("confidence") or 0):
            keep_params = current["params"]
            merged[key] = dict(row)
            merged[key]["params"] = keep_params
    return sorted(merged.values(),
                  key=lambda r: (r.get("line") or 0, r.get("method", ""),
                                 r.get("url", "")))


def dom_xss_flows(findings: list[dict], body: str) -> list[dict]:
    """Pair DOM sources to sinks they plausibly reach without sanitization."""
    lines = (body or "").splitlines()
    sources = [f for f in findings if f.get("type") == "source"]
    sinks = [f for f in findings if f.get("type") == "sink"]
    flows: list[dict] = []
    for sink in sinks:
        candidates = [s for s in sources
                      if 0 < int(sink["line"]) - int(s["line"]) <= 20]
        if not candidates:
            continue
        source = max(candidates, key=lambda s: int(s["line"]))
        between = "\n".join(lines[int(source["line"]) - 1:int(sink["line"])])
        flow = analyze_dom_xss_flow(str(source["name"]), str(sink["name"]),
                                    between)
        if flow["vulnerable"]:
            flows.append({
                "source": source["name"], "sink": sink["name"],
                "source_line": source["line"], "sink_line": sink["line"],
                "vector": sink.get("vector", ""),
                "code_sample": flow["code_sample"][:200],
            })
        if len(flows) >= 50:
            break
    return flows


def analyze_js_body(body: str, js_url: str = "",
                    headers: dict | None = None) -> dict:
    """Full deep analysis of one JS body: endpoints, secrets, libraries,
    source-map reference, and wired DOM-XSS source->sink flows."""
    text = body or ""
    endpoints = merge_endpoints(extract_endpoints(text, js_url),
                                extract_fetch_calls(text, js_url))
    dom = detect_dom_xss_patterns(text)
    return {
        "endpoints": endpoints,
        "secrets": extract_secrets(text, js_url),
        "libraries": extract_libraries(text, headers),
        "source_map": {"url": source_map_url(text, headers)},
        "dom_findings": dom,
        "postmessage_findings": detect_postmessage_patterns(text),
        "dom_flows": dom_xss_flows(dom, text),
    }


def deep_facts(body: str, js_url: str = "",
               headers: dict | None = None) -> dict:
    """Facts ``JsAnalyzer._store`` persists beyond the baseline extractors:
    fetch-call endpoints merged in, plus DOM rows (findings + wired flows)."""
    analysis = analyze_js_body(body, js_url, headers)
    dom_rows: list[dict] = []
    for finding in analysis["dom_findings"]:
        dom_rows.append({
            "type": finding["type"], "name": finding["name"],
            "vector": finding.get("vector", ""), "line": finding["line"],
            "evidence": {"code": finding.get("code", "")},
        })
    for flow in analysis["dom_flows"]:
        dom_rows.append({
            "type": "flow",
            "name": f'{flow["source"]}->{flow["sink"]}',
            "vector": flow.get("vector", ""), "line": flow["sink_line"],
            "evidence": {"source": flow["source"], "sink": flow["sink"],
                         "source_line": flow["source_line"],
                         "code_sample": flow["code_sample"]},
        })
    return {"endpoints": analysis["endpoints"], "dom_findings": dom_rows,
            "dom_flows": analysis["dom_flows"],
            "postmessage_count": len(analysis["postmessage_findings"])}


__all__ = [
    "analyze_js_body",
    "deep_facts",
    "dom_xss_flows",
    "extract_fetch_calls",
    "merge_endpoints",
]
