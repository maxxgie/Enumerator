"""HTTP verification of candidates with wildcard-aware, chain-aware classification, TLS, FP reduction."""

from __future__ import annotations

import asyncio

import httpx

from . import tls as tls_mod
from .fingerprints import FingerprintDB
from .screenshots import Screenshotter

CDN_HINTS = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "sucuri")
PARKING_HINTS = ("domain is for sale", "buy this domain", "parked free", "sedo", "godaddy")
DEFAULT_PAGE_HINTS = ("default web page", "welcome to nginx", "apache2 ubuntu default")


class Verifier:
    def __init__(self, cfg: dict, fingerprints: FingerprintDB, audit, metrics=None):
        settings = cfg.get("settings", {})
        self.concurrency = int(settings.get("concurrency", 50))
        self.timeout = float(settings.get("http_timeout", 10.0))
        self.verify_ssl = bool(settings.get("verify_ssl", True))
        self.user_agent = settings.get("user_agent", "subdomain-takeover-scanner/0.3")
        self.per_request_delay = float(settings.get("per_request_delay", 0.0))
        self.max_retry_after = float(settings.get("max_retry_after", 120.0))
        self.proxy = settings.get("proxy")
        self.enable_tls = bool(settings.get("enable_tls", True))
        self.enable_screenshots = bool(settings.get("enable_screenshots", False))
        self.report_dir = settings.get("report_dir", "reports")
        self.fingerprints = fingerprints
        self.audit = audit
        self.metrics = metrics
        self._client: httpx.AsyncClient | None = None
        self._shots: Screenshotter | None = None

    async def _fetch(self, url: str) -> tuple[int, str, dict, str]:
        for attempt in range(3):
            try:
                resp = await self._client.get(url, headers={"User-Agent": self.user_agent})
                if resp.status_code in (429, 503) and attempt < 2:
                    if self.metrics:
                        self.metrics.inc("http_429_total")
                    retry_after = resp.headers.get("Retry-After")
                    delay = min(float(retry_after) if retry_after and retry_after.isdigit()
                                else 2 ** attempt, self.max_retry_after)
                    await asyncio.sleep(delay)
                    continue
                redirect = " -> ".join(str(r.url) for r in resp.history) if resp.history else ""
                return resp.status_code, resp.text, dict(resp.headers), redirect
            except Exception:  # noqa: BLE001
                if attempt == 2:
                    return 0, "", {}, ""
                await asyncio.sleep(0.5 * (2 ** attempt))
        return 0, "", {}, ""

    async def check(self, record: dict) -> dict:
        host = record["host"]
        chain = record.get("cname_chain", [])
        fp = self.fingerprints.match_chain(chain) or self.fingerprints.match_cname(record.get("final_target"))
        wildcard = record.get("wildcard", False)
        result = {
            "subdomain": host,
            "cname_chain": chain,
            "final_target": record.get("final_target"),
            "matched_service": fp.service if fp else None,
            "confidence": fp.confidence if fp else None,
            "status": "no_fingerprint_match",
            "http_status": None,
        }
        if not fp:
            self.audit.write("verify_skip", host=host, reason="no_fingerprint_match")
            return result

        if self.per_request_delay:
            await asyncio.sleep(self.per_request_delay)
        status, body, headers, redirect = await self._fetch(f"https://{host}/")
        result["http_status"] = status
        result["status"] = self.fingerprints.classify(
            fp, body, status, headers, redirect, wildcard=wildcard)
        result["evidence"] = body[:2000]

        tl = body.lower()
        result["fp_signals"] = {
            "cdn": any(h in tl or h in str(headers).lower() for h in CDN_HINTS),
            "parking": any(h in tl for h in PARKING_HINTS),
            "default_page": any(h in tl for h in DEFAULT_PAGE_HINTS),
        }
        if any(result["fp_signals"].values()) and result["status"] == "vulnerable":
            result["status"] = "needs_manual_verification"

        if self.enable_tls:
            result["tls"] = tls_mod.analyze(host, self.timeout)

        if self.enable_screenshots and result["status"] in ("vulnerable", "needs_manual_verification"):
            if self._shots is None:
                self._shots = Screenshotter(self.report_dir)
            shot = self._shots.capture(host)
            if shot:
                result["screenshot"] = shot

        if self.metrics:
            self.metrics.inc("candidates_checked")
            if result["status"] == "vulnerable":
                self.metrics.inc("confirmed_total")
            elif result["status"] == "needs_manual_verification":
                self.metrics.inc("manual_review_total")
        self.audit.write(
            "verify", host=host, service=fp.service, http_status=status,
            classification=result["status"], confidence=fp.confidence, wildcard=wildcard)
        return result

    async def run(self, records: list[dict]) -> list[dict]:
        sem = asyncio.Semaphore(self.concurrency)
        limits = httpx.Limits(max_connections=self.concurrency,
                              max_keepalive_connections=self.concurrency)
        async with httpx.AsyncClient(verify=self.verify_ssl, timeout=self.timeout,
                                     follow_redirects=True, proxy=self.proxy,
                                     limits=limits) as client:
            self._client = client

            async def guarded(rec: dict) -> dict:
                async with sem:
                    return await self.check(rec)

            return await asyncio.gather(*(guarded(r) for r in records))