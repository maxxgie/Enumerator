from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

DEFAULT_PORTS = {"http": 80, "https": 443}
STATIC_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".woff", ".woff2", ".ttf", ".eot", ".map",
)


def canonicalize(url: str, base: str | None = None) -> str:
    raw = urljoin(base, url.strip()) if base else url.strip()
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return raw
    port = parsed.port
    if port and DEFAULT_PORTS.get(scheme) == port:
        port = None
    netloc = host if port is None else f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunparse((scheme, netloc, path, "", query, ""))


def is_static(url: str) -> bool:
    path = urlparse(url).path.lower()
    return path.endswith(STATIC_SUFFIXES)


def has_query(url: str) -> bool:
    return bool(urlparse(url).query)


def is_api(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(marker in path for marker in ("/api", "/graphql", "/v1", "/v2", "/swagger"))


def is_admin(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(marker in path for marker in ("/admin", "/wp-admin", "/console", "/manage"))