"""HTTP verification of candidates with wildcard-aware, chain-aware classification, TLS, FP reduction."""

from __future__ import annotations

import asyncio
import hashlib
from typing import cast

import httpx

from ..platform.ops import (
    Backoff,
    CircuitBreaker,
    ProxyRotator,
    RateLimiter,
    UserAgentRotator,
)
from ..reporting.screenshots import Screenshotter
from ..version import USER_AGENT
from . import tls as tls_mod
from .fingerprints import STORAGE_TAKEOVER_FINGERPRINTS, FingerprintDB

CDN_HINTS = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "sucuri")
PARKING_HINTS = ("domain is for sale", "buy this domain", "parked free", "sedo", "godaddy")
DEFAULT_PAGE_HINTS = ("default web page", "welcome to nginx", "apache2 ubuntu default")

PROVIDER_HINTS = {
    "aws s3": ("s3.amazonaws.com", "s3-website", "s3.", ".s3."),
    "aws elb": ("elb.amazonaws.com",),
    "aws route53": ("awsdns-", "ns-*.awsdns-"),
    "github pages": ("github.io",),
    "heroku": ("herokuapp.com", "herokudns"),
    "netlify": ("netlify.app", "netlify.com"),
    "vercel": ("vercel.app", "vercel-dns"),
    "shopify": ("myshopify.com",),
    "zendesk": ("zendesk.com",),
    "fastly": ("fastly.net",),
    "cloudflare": ("cloudflare.net", "cloudflare.com"),
    "azure": ("azurewebsites.net", "trafficmanager.net", "azure-dns.com"),
    "google cloud": ("googlehosted.com", "ghs.google.com", "google.com"),
    "dnsmadeeasy": ("dnsmadeeasy.com",),
    "dyn": ("dyn.com",),
    "ultradns": ("ultradns.com",),
    "ns1": ("nsone.net",),
    "gcs": ("storage.googleapis.com", "c.storage.googleapis.com"),
    "azure storage": ("blob.core.windows.net", "file.core.windows.net", "queue.core.windows.net", "table.core.windows.net"),
}


def provider_from_chain(chain: list[str]) -> str | None:
    blob = " ".join(chain or []).lower()
    for name, hints in PROVIDER_HINTS.items():
        if any(h in blob for h in hints):
            return name
    return None


class Verifier:
    def __init__(self, cfg: dict, fingerprints: FingerprintDB, audit, metrics=None,
                 transport: httpx.BaseTransport | None = None):
        settings = cfg.get("settings", {})
        self.concurrency = int(settings.get("concurrency", 50))
        self.timeout = float(settings.get("http_timeout", 10.0))
        self.verify_ssl = bool(settings.get("verify_ssl", True))
        self.user_agent = settings.get("user_agent", USER_AGENT)
        self.per_request_delay = float(settings.get("per_request_delay", 0.0))
        self.max_retry_after = float(settings.get("max_retry_after", 120.0))
        self.proxy = settings.get("proxy")
        self.enable_tls = bool(settings.get("enable_tls", True))
        self.enable_screenshots = bool(settings.get("enable_screenshots", False))
        self.report_dir = settings.get("report_dir", "reports")
        self.verify_paths = settings.get("verify_paths", ["/"])
        self.http_fallback = bool(settings.get("verify_http_fallback", True))
        self.max_body = int(settings.get("verify_max_body", 65536))
        self.transport = transport
        self.limiter = RateLimiter(
            float(settings.get("rate_limit_global", 0.0)),
            float(settings.get("rate_limit_per_host", 0.0)))
        self.breaker = CircuitBreaker(
            int(settings.get("circuit_threshold", 5)),
            float(settings.get("circuit_cooldown", 30.0)))
        self.ua = UserAgentRotator()
        self.proxies = ProxyRotator(settings.get("proxies"))
        self.backoff = Backoff(
            base=float(settings.get("retry_backoff_base", 0.5)),
            cap=float(settings.get("max_retry_after", 120.0)))
        self.fingerprints = fingerprints
        self.audit = audit
        self.metrics = metrics
        self._client: httpx.AsyncClient | None = None
        self._shots: Screenshotter | None = None

    async def _fetch(self, url: str) -> tuple[int, str, dict, str]:
        host = url.split("://", 1)[-1].split("/", 1)[0]
        if not self.breaker.allow(host):
            return 0, "", {}, ""
        self.limiter.wait(host)
        for attempt in range(3):
            try:
                assert self._client is not None
                resp = await self._client.get(
                    url, headers={"User-Agent": self.ua.next()})
                if resp.status_code in (429, 503) and attempt < 2:
                    if self.metrics:
                        self.metrics.inc("http_429_total")
                    retry_after = resp.headers.get("Retry-After")
                    delay = self.backoff.delay(attempt + 1, resp.status_code,
                                               retry_after)
                    await asyncio.sleep(delay)
                    continue
                if resp.status_code in (401, 403):
                    self.breaker.record(host, False)
                else:
                    self.breaker.record(host, True)
                redirect = " -> ".join(str(r.url) for r in resp.history) if resp.history else ""
                return resp.status_code, resp.text, dict(resp.headers), redirect
            except Exception:
                self.breaker.record(host, False)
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
            "provider": provider_from_chain(chain),
            "status": "no_fingerprint_match",
            "http_status": None,
        }
        if not fp:
            if chain and not record.get("a_records") and not record.get("aaaa_records"):
                result["status"] = "needs_manual_verification"
                result["evidence"] = "dangling CNAME without A/AAAA"
                self.audit.write("verify_dangling", host=host, chain=chain)
            else:
                self.audit.write("verify_skip", host=host, reason="no_fingerprint_match")
            return result

        if self.per_request_delay:
            await asyncio.sleep(self.per_request_delay)
        schemes = ["https"] + (["http"] if self.http_fallback else [])
        paths = list(getattr(fp, "verify_paths", None) or self.verify_paths)
        status: int = 0
        body: str = ""
        headers: dict = {}
        redirect: str = ""
        for scheme in schemes:
            for path in paths:
                status, body, headers, redirect = await self._fetch(
                    f"{scheme}://{host}{path}")
                if status:
                    break
            if status:
                break
        result["http_status"] = status
        result["status"] = self.fingerprints.classify(
            fp, body, status, headers, redirect, wildcard=wildcard)
        if (chain and not record.get("a_records") and not record.get("aaaa_records")
                and result["status"] in ("not_vulnerable", "no_fingerprint_match")):
            result["status"] = "needs_manual_verification"
        result["evidence"] = body[:2000]
        result["content_hash"] = hashlib.sha256(
            body[: self.max_body].encode("utf-8", "replace")).hexdigest()
        result["redirect_chain"] = redirect
        result["header_hash"] = hashlib.sha256(
            str(sorted((headers or {}).items())).encode("utf-8", "replace")).hexdigest()

        tl = body.lower()
        result["fp_signals"] = {
            "cdn": any(h in tl or h in str(headers).lower() for h in CDN_HINTS),
            "parking": any(h in tl for h in PARKING_HINTS),
            "default_page": any(h in tl for h in DEFAULT_PAGE_HINTS),
        }
        if any(result["fp_signals"].values()) and result["status"] == "vulnerable":
            result["status"] = "needs_manual_verification"

        if self.enable_tls:
            result["tls"] = await asyncio.to_thread(
                tls_mod.analyze, host, self.timeout)

        if self.enable_screenshots and result["status"] in ("vulnerable", "needs_manual_verification"):
            if self._shots is None:
                self._shots = Screenshotter(self.report_dir)
            shot = await asyncio.to_thread(self._shots.capture, host)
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

    async def check_ns_delegation(self, record: dict) -> dict:
        """Check NS delegation for potential takeover."""
        host = record["host"]
        ns_records = record.get("ns_records", [])
        
        if not ns_records:
            self.audit.write("verify_ns_delegation", host=host, reason="no_ns_records")
            return {"subdomain": host, "status": "no_ns_records"}
        
        from .fingerprints import NS_DELEGATION_FINGERPRINTS
        
        results = {
            "subdomain": host,
            "ns_records": ns_records,
            "delegation_checks": [],
            "status": "no_issue"
        }
        
        for ns in ns_records:
            ns_lower = ns.lower()
            for fp in NS_DELEGATION_FINGERPRINTS:
                if fp.nameserver.replace("*", "") in ns_lower or ns_lower.endswith(fp.nameserver.replace("*", "")):
                    # This NS matches a known provider pattern, check for delegation issues
                    # In a real implementation, we'd query the nameserver directly
                    # For now, we flag it as needing manual verification
                    results["delegation_checks"].append({
                        "nameserver": ns,
                        "provider": fp.provider,
                        "pattern": fp.pattern,
                        "description": fp.description,
                        "confidence": fp.confidence,
                        "check_type": "ns_delegation"
                    })
                    results["status"] = "needs_manual_verification"
        
        if results["status"] == "needs_manual_verification":
            self.audit.write("verify_ns_delegation_vulnerable", host=host,
                           checks=results["delegation_checks"])
        else:
            self.audit.write("verify_ns_delegation", host=host, status="clean")

        return results

    async def check_storage_takeover(self, record: dict) -> dict:
        """Check cloud storage bucket/blob for potential takeover."""
        host = record["host"]
        chain = record.get("cname_chain", [])
        cname_target = record.get("final_target", "")
        
        results = {
            "subdomain": host,
            "cname_chain": chain,
            "final_target": cname_target,
            "storage_checks": [],
            "status": "no_issue"
        }
        
        if not cname_target:
            self.audit.write("verify_storage_takeover", host=host, reason="no_cname_target")
            return results
        
        cname_lower = cname_target.lower()
        
        for fp in STORAGE_TAKEOVER_FINGERPRINTS:
            if fp.cname_pattern.lower() in cname_lower:
                # This CNAME target matches a known storage provider pattern
                # Probe the target directly to check for takeover
                probe_urls = []
                for path in (fp.verify_paths or ["/"]):
                    probe_urls.append(f"http://{cname_target}{path}")
                    probe_urls.append(f"https://{cname_target}{path}")
                
                for probe_url in probe_urls:
                    try:
                        status, body, _headers, _redirect = await self._fetch(probe_url)
                    except Exception:
                        continue
                    
                    body_lower = body.lower()
                    fingerprint_found = fp.fingerprint.lower() in body_lower
                    status_match = fp.http_status is None or status == fp.http_status
                    
                    if fingerprint_found and status_match:
                        results["storage_checks"].append({
                            "target": cname_target,
                            "provider": fp.provider,
                            "asset_type": fp.asset_type,
                            "cname_pattern": fp.cname_pattern,
                            "fingerprint": fp.fingerprint,
                            "http_status": status,
                            "confidence": fp.confidence,
                            "probe_url": probe_url,
                            "check_type": "storage_takeover"
                        })
                        results["status"] = "needs_manual_verification"
                        break
        
        if results["status"] == "needs_manual_verification":
            self.audit.write("verify_storage_takeover_vulnerable", host=host,
                           checks=results["storage_checks"])
        else:
            self.audit.write("verify_storage_takeover", host=host, status="clean")
        
        return results

    async def run(self, records: list[dict]) -> list[dict]:
        sem = asyncio.Semaphore(self.concurrency)
        limits = httpx.Limits(max_connections=self.concurrency,
                              max_keepalive_connections=self.concurrency)
        async with httpx.AsyncClient(verify=self.verify_ssl, timeout=self.timeout,
                                     follow_redirects=True, proxy=self.proxy,
                                     limits=limits,
                                     transport=cast(httpx.AsyncBaseTransport | None, self.transport)) as client:
            self._client = client

            async def guarded(rec: dict) -> dict:
                async with sem:
                    return await self.check(rec)

            return await asyncio.gather(*(guarded(r) for r in records))