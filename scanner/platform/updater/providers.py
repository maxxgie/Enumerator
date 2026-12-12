"""Release providers: where manifests and artifacts come from.

Two providers share one transport interface so the update service never
cares about the source:

* :class:`GitHubReleaseProvider` — public GitHub Releases of a
  ``owner/repo`` (latest stable, or newest matching prerelease channel).
* :class:`HttpReleaseProvider` — a directly hosted ``manifest_url``
  (self-hosted/private channels); artifact URLs resolve relative to it.

Transports are injectable for tests; the default uses ``urllib`` with
bounded retries on transient failures (timeouts, connection errors,
HTTP 5xx).  Download URLs must be HTTPS (plain HTTP is accepted only
for loopback hosts, e.g. local test servers).
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from ...version import USER_AGENT
from .models import DownloadError, ReleaseFetch

FetchBytes = Callable[[str, dict, float], bytes]
FetchToFile = Callable[[str, Path, dict, float], int]
SleepFn = Callable[[float], None]

_TRANSIENT_HTTP = {408, 429, 500, 502, 503, 504}


def _validate_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
        return
    raise DownloadError(f"refusing non-HTTPS download URL: {url!r}")


def _urllib_fetch_bytes(url: str, headers: dict, timeout: float) -> bytes:
    request = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _urllib_fetch_to_file(url: str, dest: Path, headers: dict, timeout: float) -> int:
    request = urllib.request.Request(url, headers=headers, method="GET")
    written = 0
    with urllib.request.urlopen(request, timeout=timeout) as response, open(dest, "wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            written += len(chunk)
    return written


class ReleaseProvider(Protocol):
    """Everything the update service needs from a release source."""

    def fetch_release(self) -> ReleaseFetch: ...

    def download(self, url: str, dest: Path) -> int: ...


class _RetryingTransport:
    def __init__(self, timeout: float = 30.0, retries: int = 2,
                 fetch_bytes: FetchBytes | None = None,
                 fetch_to_file: FetchToFile | None = None,
                 sleep: SleepFn = time.sleep) -> None:
        self.timeout = timeout
        self.retries = max(0, retries)
        self._fetch_bytes = fetch_bytes or _urllib_fetch_bytes
        self._fetch_to_file = fetch_to_file or _urllib_fetch_to_file
        self._sleep = sleep

    def _attempts(self, fn, what: str):
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return fn()
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if exc.code not in _TRANSIENT_HTTP:
                    raise DownloadError(f"{what} failed: HTTP {exc.code} for {exc.url}") from exc
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                last_exc = exc
            if attempt < self.retries:
                self._sleep(min(0.5 * (2 ** attempt), 8.0))
        raise DownloadError(f"{what} failed after {self.retries + 1} attempt(s): {last_exc}")

    def fetch_bytes(self, url: str, headers: dict | None = None) -> bytes:
        _validate_url(url)
        return self._attempts(lambda: self._fetch_bytes(url, headers or {}, self.timeout),
                              f"download of {url}")

    def download(self, url: str, dest: Path, headers: dict | None = None) -> int:
        _validate_url(url)
        return self._attempts(
            lambda: self._fetch_to_file(url, dest, headers or {}, self.timeout),
            f"download of {url}")


class GitHubReleaseProvider:
    """GitHub Releases provider for a public ``owner/repo``."""

    def __init__(self, repository: str, channel: str = "stable",
                 token: str | None = None, api_base: str = "https://api.github.com",
                 transport: _RetryingTransport | None = None) -> None:
        if "/" not in repository:
            raise DownloadError(f"invalid GitHub repository: {repository!r}")
        self.repository = repository
        self.channel = channel
        self.token = token if token is not None else (
            os.environ.get("ENUMERATOR_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN"))
        self.api_base = api_base.rstrip("/")
        self.transport = transport or _RetryingTransport()

    def _headers(self, *, api: bool = False, accept: str | None = None) -> dict:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": accept or ("application/vnd.github+json" if api else "*/*"),
        }
        if api and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _release_json(self) -> dict:
        if self.channel == "stable":
            url = f"{self.api_base}/repos/{self.repository}/releases/latest"
        else:
            url = f"{self.api_base}/repos/{self.repository}/releases?per_page=20"
        data = self.transport.fetch_bytes(url, self._headers(api=True))
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DownloadError(f"release listing is not valid JSON: {exc}") from exc
        if isinstance(parsed, list):
            for entry in parsed:
                if entry.get("draft"):
                    continue
                if self.channel == "stable" and entry.get("prerelease"):
                    continue
                return entry
            raise DownloadError(f"no release found for channel {self.channel!r}")
        return parsed

    def fetch_release(self) -> ReleaseFetch:
        release = self._release_json()
        assets = {str(a.get("name")): a for a in release.get("assets", []) if a.get("name")}
        manifest_asset = _find_asset(assets, "manifest.json")
        if manifest_asset is None:
            raise DownloadError(
                f"release {release.get('tag_name')!r} has no manifest.json asset")
        manifest_bytes = self._download_asset(manifest_asset)
        signature_b64 = None
        sig_asset = _find_asset(assets, "manifest.json.sig")
        if sig_asset is not None:
            signature_b64 = self._download_asset(sig_asset).decode("utf-8", "replace").strip()
        urls: dict[str, str] = {}
        for name, asset in assets.items():
            urls[name] = self._asset_url(asset, download=False)
        return ReleaseFetch(manifest_bytes=manifest_bytes, signature_b64=signature_b64,
                            artifact_urls=urls,
                            source=f"github:{self.repository}@{release.get('tag_name', '')}")

    def _asset_url(self, asset: dict, *, download: bool) -> str:
        if self.token and asset.get("url"):
            return str(asset["url"])
        url = asset.get("browser_download_url") or asset.get("url") or ""
        return str(url)

    def _download_asset(self, asset: dict) -> bytes:
        url = self._asset_url(asset, download=True)
        headers = self._headers(api=bool(self.token and asset.get("url")),
                                accept="application/octet-stream" if self.token else None)
        return self.transport.fetch_bytes(url, headers)

    def download(self, url: str, dest: Path) -> int:
        headers = self._headers(api=bool(self.token and "api.github.com" in url),
                                accept="application/octet-stream" if self.token else None)
        return self.transport.download(url, dest, headers)


def _find_asset(assets: dict, wanted: str) -> dict | None:
    for name, asset in assets.items():
        if name.lower() == wanted.lower():
            return asset
    return None


class HttpReleaseProvider:
    """Directly hosted manifest provider (generic/self-hosted channel)."""

    def __init__(self, manifest_url: str, transport: _RetryingTransport | None = None) -> None:
        self.manifest_url = manifest_url
        self.transport = transport or _RetryingTransport()

    def fetch_release(self) -> ReleaseFetch:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        manifest_bytes = self.transport.fetch_bytes(self.manifest_url, headers)
        signature_b64 = None
        try:
            sig = self.transport.fetch_bytes(self.manifest_url + ".sig", headers)
            signature_b64 = sig.decode("utf-8", "replace").strip()
        except DownloadError:
            signature_b64 = None
        return ReleaseFetch(manifest_bytes=manifest_bytes, signature_b64=signature_b64,
                            artifact_urls={}, source=f"http:{self.manifest_url}")

    def download(self, url: str, dest: Path) -> int:
        return self.transport.download(url, dest, {"User-Agent": USER_AGENT})


def build_provider(cfg, transport: _RetryingTransport | None = None) -> ReleaseProvider:
    """Build the provider named by an ``UpdateConfig``."""
    provider_name = (getattr(cfg, "provider", "github") or "github").lower()
    if cfg.manifest_url:
        return HttpReleaseProvider(cfg.manifest_url, transport)
    if provider_name == "github":
        return GitHubReleaseProvider(cfg.repository, channel=cfg.channel, transport=transport)
    if provider_name == "http":
        local = getattr(cfg, "manifest_url", None)
        if not local:
            raise DownloadError("http update provider requires update.manifest_url")
        return HttpReleaseProvider(local, transport)
    raise DownloadError(f"unknown update provider: {provider_name!r}")


__all__ = [
    "GitHubReleaseProvider",
    "HttpReleaseProvider",
    "ReleaseProvider",
    "_RetryingTransport",
    "build_provider",
]
