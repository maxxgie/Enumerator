from __future__ import annotations

from urllib.parse import urlparse

from ..crawl.canonical import has_query, is_admin, is_api, is_static

# Path markers for state-changing / security-relevant functionality.
# URLs carrying these are crawled sooner than equally-shaped generic
# pages: authentication, payment and account functions are where the
# consequential server-side decisions live.
_SENSITIVE_PATH_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/register",
    "/signup",
    "/auth",
    "/reset",
    "/password",
    "/checkout",
    "/pay",
    "/payment",
    "/account",
    "/profile",
    "/upload",
    "/download",
    "/export",
    "/invoice",
    "/order",
)

# Endpoint-classification adjustments (negative = crawl sooner).
# Applied only when a caller already knows the classification (e.g. a
# profiled endpoint being re-queued); URL-only callers get just the
# sensitive-path signal below.
_CLASS_ADJUSTMENTS = {
    "administration": -5,
    "password_reset": -8,
    "authentication": -5,
    "registration": -5,
    "file_upload": -6,
    "file_download": -5,
    "payments": -6,
    "checkout": -6,
    "graphql": -4,
    "websocket": -4,
    "orders": -4,
    "invoices": -4,
    "session": -3,
    "profile": -3,
    "messaging": -2,
    "search": -2,
    "api": -2,
}


def priority_for(
    url: str, depth: int = 0, has_params: bool = False, classifications: list[str] | None = None
) -> int:
    """Crawl queue priority (lower = sooner).

    Legacy bands are preserved exactly — admin 10, parameterised 20,
    API 25, generic 40, static assets 90 — then small, capped
    adjustments pull security-relevant URLs earlier within their band.
    Static assets always stay in the last band regardless of signals.
    """
    if is_admin(url):
        score = 10
    elif has_params or has_query(url):
        score = 20
    elif is_api(url):
        score = 25
    else:
        score = 40
    if is_static(url):
        return max(0, 90 + depth * 5)

    path = urlparse(url).path.lower()
    if any(marker in path for marker in _SENSITIVE_PATH_MARKERS):
        score -= 5
    for cls in classifications or []:
        score += _CLASS_ADJUSTMENTS.get(str(cls).lower(), 0)
    return max(0, score + depth * 5)
