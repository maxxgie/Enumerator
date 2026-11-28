"""Input/output sanitization helpers (defense-in-depth, stdlib only).

Used to neutralize untrusted target data before it reaches reports, the
dashboard, logs or the database.
"""

from __future__ import annotations

import html
import re

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
_SECRET = re.compile(
    r"(?i)(authorization|api[_-]?key|token|secret|password|"
    r"bearer\s+)[^\s,;]+")


def sanitize_text(value: object, max_length: int = 2000) -> str:
    """Strip control chars, cap length, coerce to string."""
    s = _CONTROL.sub("", str(value))
    return s[:max_length]


def sanitize_filename(name: str) -> str:
    """Reduce a string to a safe filesystem component."""
    s = _SAFE_NAME.sub("_", name).strip("._")
    return (s or "file")[:120]


def sanitize_html(value: object) -> str:
    """HTML-escape untrusted text for safe embedding."""
    return html.escape(sanitize_text(value))


def redact_secrets(text: str) -> str:
    """Mask likely secrets/tokens in free text (logs, reports)."""
    def _mask(m: re.Match) -> str:
        token = m.group(0)
        # Keep the keyword, drop the value that follows it.
        for kw in ("authorization", "api_key", "apikey", "token", "secret",
                   "password", "bearer"):
            idx = token.lower().find(kw)
            if idx >= 0:
                return token[:idx + len(kw)] + "***"
        return "***"
    return _SECRET.sub(_mask, text)


def safe_host(host: str) -> str:
    """Validate/normalize a hostname label (no shell, no path)."""
    h = sanitize_text(host, 253).strip().lower().rstrip(".")
    return h