"""Hostname validation shared by ingestion and workflow modules.

Crawled asset filenames, URLs and IPs sometimes reach the ``targets`` table
typed as ``subdomain`` (e.g. ``00436a...-tc.jpg`` or ``10903.rss``). They are
never real hostnames and silently break downstream collectors. ``valid_hostname``
is the single chokepoint used to reject them.
"""

from __future__ import annotations

import re

# Dot-separated DNS labels with an alphabetic TLD. Underscores are allowed in
# labels (common in real service subdomains); punycode (xn--) matches too.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")

# File / feed / media extensions that are never hostnames. A bare filename like
# ``10903.rss`` otherwise looks like ``<label>.<tld>`` to the regex above.
_ASSET_EXT = (
    ".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm",
    ".pdf", ".zip", ".gz", ".wasm", ".txt", ".json", ".xml", ".csv",
    ".rss", ".atom", ".webmanifest", ".mjs", ".cjs", ".md", ".markdown",
    ".log", ".tmp", ".dat", ".bin", ".exe", ".dll", ".so", ".dylib",
    ".jar", ".war", ".class", ".scss", ".sass", ".less", ".hbs", ".ejs",
    ".pug", ".bak", ".swp", ".lock", ".apk", ".dmg", ".iso", ".tar",
    ".bz2", ".xz", ".7z", ".rar", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".epub",
)


def normalize_hostname(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def is_wildcard_hostname(value: str) -> bool:
    """True when *value* is a wildcard pattern like ``*.example.com``."""
    v = normalize_hostname(value)
    return v.startswith("*.") and len(v) > 2


def valid_hostname(value: str) -> bool:
    """True when *value* is a plausible DNS hostname (not a filename/URL/IP).

    Wildcard patterns (``*.example.com``) are accepted so callers can store
    scope roots that resolve to many concrete subdomains.
    """
    v = normalize_hostname(value)
    if not v or len(v) > 253 or "/" in v or ":" in v or "@" in v or "?" in v:
        return False
    if v.endswith(_ASSET_EXT):
        return False
    if is_wildcard_hostname(v):
        return bool(_HOSTNAME_RE.match(v[2:]))
    return bool(_HOSTNAME_RE.match(v))