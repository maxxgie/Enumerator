"""Deep-link domain ownership verification (assetlinks / AASA).

Static capability only: fetches the well-known association files for
candidate hosts and reports whether this app's package / signing
certificate is claimed. Network fetches are injected for testability;
the default fetcher uses urllib with a short timeout and size cap.
"""

from __future__ import annotations

from typing import Any

import json
import urllib.request
from collections.abc import Callable

Fetcher = Callable[[str], "bytes | None"]

_MAX_BYTES = 256 * 1024


def _default_fetch(url: str, timeout: float = 6.0) -> bytes | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Enumerator-Mobile/1"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read(_MAX_BYTES + 1)
    except Exception:
        return None


def check_assetlinks(
    host: str, package_name: str, cert_sha256: str = "", fetch: Fetcher | None = None
) -> dict:
    fetch = fetch or _default_fetch
    url = f"https://{host}/.well-known/assetlinks.json"
    raw = fetch(url)
    result: dict[str, Any] = {
        "host": host,
        "url": url,
        "fetched": raw is not None,
        "claimed": False,
        "matching_cert": False,
        "handles": [],
    }
    if not raw:
        return result
    try:
        statements = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        result["parse_error"] = True
        return result
    for stmt in statements if isinstance(statements, list) else []:
        if not isinstance(stmt, dict):
            continue
        handle = (stmt.get("target") or {}).get("package_name") or ""
        result["handles"].append(str(handle))
        if handle == package_name:
            result["claimed"] = True
            digests = (stmt.get("target") or {}).get("sha256_cert_fingerprints") or []
            norm = {str(d).replace(":", "").lower() for d in digests}
            if cert_sha256.lower() in norm:
                result["matching_cert"] = True
    return result


def check_aasa(host: str, bundle_id: str, fetch: Fetcher | None = None) -> dict:
    fetch = fetch or _default_fetch
    url = f"https://{host}/.well-known/apple-app-site-association"
    raw = fetch(url)
    result = {"host": host, "url": url, "fetched": raw is not None, "claimed": False, "app_ids": []}
    if not raw:
        return result
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        result["parse_error"] = True
        return result
    app_ids = ((data.get("applinks") or {}).get("apps") or []) if isinstance(data, dict) else []
    result["app_ids"] = [str(a) for a in app_ids]
    result["claimed"] = any(
        str(a).endswith(f".{bundle_id}") or str(a) == bundle_id for a in app_ids
    )
    return result


def verify_deep_link_hosts(
    hosts,
    package_name: str,
    cert_sha256: str = "",
    platform: str = "android",
    fetch: Fetcher | None = None,
    limit: int = 10,
) -> list[dict]:
    out = []
    seen: set[str] = set()
    for host in hosts or []:
        host = str(host).strip().lower()
        if not host or host in seen or "/" in host or "." not in host:
            continue
        seen.add(host)
        if platform == "ios":
            out.append(check_aasa(host, package_name, fetch=fetch))
        else:
            out.append(check_assetlinks(host, package_name, cert_sha256, fetch=fetch))
        if len(out) >= limit:
            break
    return out


def unclaimed_results(results) -> list[dict]:
    return [r for r in (results or []) if r.get("fetched") and not r.get("claimed")]
