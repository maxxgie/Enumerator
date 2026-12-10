"""Response analysis and differential comparison.

Pure functions over plain data (status, headers, body, timing) so they
are unit-testable without a transport. Used by the mutation engine to
decide whether a mutated request changed application behaviour, and by
the research assistant to summarise what a response shows. Headers are
handled case-insensitively; bodies are compared structurally (JSON
skeleton) as well as textually.
"""

from __future__ import annotations

import json
import re

__all__ = [
    "analyze_response",
    "diff_responses",
    "summarize_response",
]

_SENSITIVE_HINTS = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|ssn|credit|card|"
    r"private[_-]?key|authorization|bearer|session[_-]?id|"
    r"internal|debug|stack[_-]?trace)", re.IGNORECASE)
_ERROR_HINTS = re.compile(
    r"(sql syntax|traceback|exception|stack trace|warning:|fatal error|"
    r"line \d+|ora-\d+|mysql_fetch|pg_query|unclosed quotation)", re.IGNORECASE)
_PERMISSION_HINTS = re.compile(
    r"(permission denied|access denied|forbidden|not authorized|"
    r"unauthorized|insufficient rights|access control)", re.IGNORECASE)


def _json_skeleton(value, depth: int = 0, max_depth: int = 3) -> object:
    if depth >= max_depth:
        return "..."
    if isinstance(value, dict):
        return {k: _json_skeleton(value[k], depth + 1, max_depth)
                for k in sorted(value.keys())[:50]}
    if isinstance(value, list):
        if not value:
            return []
        return [_json_skeleton(value[0], depth + 1, max_depth),
                f"<list len={len(value)}>" if len(value) > 1 else ""]
    if isinstance(value, bool):
        return "<bool>"
    if isinstance(value, (int, float)):
        return "<num>"
    if value is None:
        return None
    return "<str>"


def _json_shapes(body: str) -> tuple[object | None, set[str]]:
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return None, set()
    keys: set[str] = set()

    def walk(v, prefix=""):
        if isinstance(v, dict):
            for k, sub in v.items():
                p = f"{prefix}.{k}" if prefix else str(k)
                keys.add(p)
                walk(sub, p)
        elif isinstance(v, list):
            for item in v[:5]:
                walk(item, prefix)

    walk(parsed)
    return _json_skeleton(parsed), keys


def analyze_response(status: int, headers: dict | None = None,
                     body: str = "", timing_ms: float | None = None) -> dict:
    """Analyse one response into a research-facing summary dict."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body = body or ""
    skeleton, keys = _json_shapes(body)
    is_json = skeleton is not None
    content_type = hdrs.get("content-type", "")
    lowered = body.lower()
    flags: list[str] = []
    if _ERROR_HINTS.search(body):
        flags.append("error_disclosure")
    if _PERMISSION_HINTS.search(body):
        flags.append("permission_signal")
    if 300 <= status < 400 and hdrs.get("location"):
        flags.append("redirect")
    if status in (401, 403):
        flags.append("auth_challenge")
    if status == 429:
        flags.append("rate_limited")
    sensitive_keys = sorted(k for k in keys if _SENSITIVE_HINTS.search(k))
    if sensitive_keys:
        flags.append("sensitive_json_keys")
    return {
        "status": int(status),
        "content_type": content_type,
        "body_length": len(body),
        "is_json": is_json,
        "json_skeleton": skeleton,
        "json_keys": sorted(keys),
        "sensitive_keys": sensitive_keys,
        "redirect_location": hdrs.get("location", ""),
        "set_cookie": hdrs.get("set-cookie", ""),
        "flags": flags,
        "timing_ms": timing_ms,
        "body_preview": body[:300],
        "looks_like_login": bool(
            re.search(r"(type=[\"']password[\"']|name=[\"']password[\"']|"
                      r"sign in|log in|login form)", lowered)),
    }


def summarize_response(analysis: dict) -> str:
    parts = [f"HTTP {analysis.get('status')}"]
    if analysis.get("content_type"):
        parts.append(analysis["content_type"].split(";")[0].strip())
    parts.append(f"len={analysis.get('body_length', 0)}")
    if analysis.get("is_json"):
        parts.append(f"json keys={len(analysis.get('json_keys') or [])}")
    if analysis.get("sensitive_keys"):
        parts.append("sensitive keys: " + ", ".join(
            analysis["sensitive_keys"][:5]))
    if analysis.get("flags"):
        parts.append("flags: " + ", ".join(analysis["flags"]))
    if analysis.get("redirect_location"):
        parts.append(f"-> {analysis['redirect_location'][:80]}")
    if analysis.get("timing_ms") is not None:
        parts.append(f"{analysis['timing_ms']:.0f}ms")
    return ", ".join(parts)


def diff_responses(baseline: dict, mutated: dict) -> dict:
    """Compare two analyze_response() dicts.

    Returns status/header/body change descriptions, a meaningfulness
    score (0-100), and whether application behaviour plausibly changed.
    Redirect-to-login and 401/403 transitions are meaningful; body
    whitespace/token churn is not.
    """
    changes: list[str] = []
    score = 0

    bs, ms = baseline.get("status"), mutated.get("status")
    if bs != ms:
        changes.append(f"status {bs} -> {ms}")
        score += 40
        # Enforcement transitions are the strongest authz signal.
        if ms in (401, 403) or (bs in (401, 403) and ms and ms < 400):
            score += 25
            changes.append("auth enforcement transition")

    b_loc = baseline.get("redirect_location") or ""
    m_loc = mutated.get("redirect_location") or ""
    if b_loc != m_loc:
        changes.append(f"redirect '{b_loc[:60]}' -> '{m_loc[:60]}'")
        score += 15

    b_keys = set(baseline.get("json_keys") or [])
    m_keys = set(mutated.get("json_keys") or [])
    added = sorted(m_keys - b_keys)
    removed = sorted(b_keys - m_keys)
    if added:
        changes.append(f"json keys added: {', '.join(added[:6])}")
        score += 20
    if removed:
        changes.append(f"json keys removed: {', '.join(removed[:6])}")
        score += 15

    if baseline.get("json_skeleton") != mutated.get("json_skeleton") \
            and baseline.get("is_json") and mutated.get("is_json"):
        changes.append("json structure changed")
        score += 10

    b_len = baseline.get("body_length", 0)
    m_len = mutated.get("body_length", 0)
    if b_len and m_len:
        ratio = abs(m_len - b_len) / max(b_len, 1)
        if ratio > 0.15:
            changes.append(f"body length {b_len} -> {m_len} "
                           f"({ratio:+.0%})")
            score += min(20, int(ratio * 40))
    elif b_len != m_len:
        changes.append(f"body length {b_len} -> {m_len}")
        score += 10

    b_flags = set(baseline.get("flags") or [])
    m_flags = set(mutated.get("flags") or [])
    new_flags = sorted(m_flags - b_flags)
    if new_flags:
        changes.append("new flags: " + ", ".join(new_flags))
        score += 15
    lost_flags = sorted(b_flags - m_flags)
    if lost_flags:
        changes.append("lost flags: " + ", ".join(lost_flags))

    if mutated.get("looks_like_login") and not baseline.get("looks_like_login"):
        changes.append("mutated response looks like a login page")
        score += 20
    if baseline.get("looks_like_login") and not mutated.get("looks_like_login"):
        changes.append("baseline was login-like, mutated is not")
        score += 10

    bt, mt = baseline.get("timing_ms"), mutated.get("timing_ms")
    timing_delta = None
    if bt is not None and mt is not None:
        timing_delta = round(float(mt) - float(bt), 1)
        if abs(timing_delta) > 500:
            changes.append(f"timing delta {timing_delta:+.0f}ms")
            score += 5

    score = max(0, min(100, score))
    permission_signal = bool(
        "permission_signal" in m_flags
        or (ms in (401, 403) and bs and bs < 400))
    return {
        "behavior_changed": score >= 30,
        "meaningfulness": score,
        "changes": changes,
        "status_before": bs, "status_after": ms,
        "keys_added": added, "keys_removed": removed,
        "new_flags": new_flags, "lost_flags": lost_flags,
        "permission_signal": permission_signal,
        "timing_delta_ms": timing_delta,
        "summary": "; ".join(changes) if changes else "no meaningful change",
    }
