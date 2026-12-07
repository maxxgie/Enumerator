"""Additional real-bug check packs (force-multipliers, passive sweeps, and
deepened engine probes).

These reuse the V2 security engine primitives from ``.modules`` and register as
ordinary ``SecurityModule`` entries. Safe checks run by default; destabilising or
intrusive probes are opt-in via ``ENUMERATOR_ENABLE_<NAME>=1`` and otherwise
report ``skipped``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import secrets

from .engine import ModuleOutput, SecurityModule
from .modules import _Base, _ev, _finding, _risky_enabled

_SPEC_PATHS = (
    "/swagger.json", "/openapi.json", "/v3/api-docs", "/api-docs",
    "/swagger/v1/swagger.json", "/openapi.yaml",
)

_BACKUP_PATHS = (
    "/backup.zip", "/backup.tar.gz", "/site.tar.gz", "/www.zip",
    "/.git/config", "/.env.local", "/.env.production", "/docker-compose.yml",
    "/package.json", "/.npmrc", "/config.php.bak", "/wp-config.php.bak",
    "/index.php~", "/.DS_Store", "/database.sql", "/dump.sql",
)

_CMS_PROBES = (
    ("/wp-json/wp/v2/users", "wp-json", "medium", "WordPress user enumeration"),
    ("/xmlrpc.php", "xmlrpc", "medium", "WordPress xmlrpc.php exposed"),
    ("/wp-login.php", "wp-login", "low", "WordPress login exposed"),
    ("/actuator/health", "status", "low", "Spring Actuator health exposed"),
    ("/actuator/env", "propertySources", "high", "Spring Actuator env exposed"),
    ("/jenkins/login", "jenkins", "low", "Jenkins login exposed"),
    ("/grafana/login", "grafana", "low", "Grafana login exposed"),
    ("/swagger-ui/index.html", "swagger", "low", "Swagger UI exposed"),
    ("/.well-known/security.txt", "Contact", "informational",
     "security.txt present"),
)

_PII_RULES = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "high"),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), "high"),
    ("internal_ip", re.compile(
        r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"),
     "low"),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){13,16}\b"), "medium"),
)

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_WEAK_SECRETS = ("secret", "password", "123456", "key", "jwt_secret",
                 "changeme", "test", "admin")
_URL_PARAM_RE = re.compile(
    r"(?i)(url|uri|link|src|dest|redirect|next|image|file|path|feed|host|"
    r"callback|webhook|proxy|fetch|load|target)")


def _b64(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


class OpenApiIngestChecks(_Base):
    """Force-multiplier: ingest OpenAPI/Swagger specs into intel + params."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        evidence, findings = [], []
        endpoints = 0
        for path in _SPEC_PATHS:
            try:
                r = await client.get(base + path)
            except Exception:
                continue
            ctype = r.headers.get("content-type", "")
            if r.status_code != 200 or ("json" not in ctype and "yaml" not in ctype):
                continue
            spec = {}
            if "json" in ctype:
                try:
                    spec = json.loads(r.text or "{}")
                except ValueError:
                    continue
            else:
                continue
            paths = spec.get("paths") or {}
            if not isinstance(paths, dict) or not paths:
                continue
            evidence.append(_ev(
                base + path, "OpenAPI spec discovered", (r.text or "")[:4000],
                {"endpoints": len(paths)}, "low", 70, "openapi"))
            for route, ops in list(paths.items())[:500]:
                if not isinstance(ops, dict):
                    continue
                for method, op in ops.items():
                    if method.lower() not in ("get", "post", "put", "patch", "delete"):
                        continue
                    endpoints += 1
                    params = [p.get("name") for p in (op.get("parameters") or [])
                              if isinstance(p, dict) and p.get("name")]
                    ctx.db.record_intel(
                        ctx.program_id, f"{method.upper()} {route}", "openapi",
                        "openapi", 70,
                        {"spec": path, "params": params,
                         "auth": bool(spec.get("security"))})
                    for name in params:
                        ctx.db.record_parameter_intel(
                            ctx.program_id, str(name), "query", base + route,
                            method.upper(), source="openapi")
            findings.append(_finding(
                "OpenAPI spec exposed", f"{len(paths)} routes discovered at {path}.",
                "low", 60, base + path, "200",
                "Restrict API documentation in production.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))
            break
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"endpoints": endpoints}, evidence=evidence,
                            findings=findings)


class ContentDiscoveryChecks(_Base):
    """Wordlist-driven backup/source file probing with a 404 baseline."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        baseline = await client.get(base + "__kilo_negctrl_"
                                    + secrets.token_hex(8) + "/")
        base_len = len(baseline.text or "")
        evidence, findings = [], []
        for path in _BACKUP_PATHS:
            r = await client.get(base + path.lstrip("/"))
            body = r.text or ""
            found = (r.status_code == 200 and len(body) > 32
                     and abs(len(body) - base_len) > 16)
            evidence.append(_ev(
                base + path.lstrip("/"), "content discovery probe", body[:2000],
                {"status": r.status_code, "size": len(body),
                 "baseline_size": base_len, "found": found},
                "low" if found else "info", 65 if found else 50))
            if found:
                findings.append(_finding(
                    f"Exposed backup/source file {path}",
                    "A sensitive file returned content distinct from baseline.",
                    "medium", 60, base + path.lstrip("/"), "538",
                    "Remove the file from the web root.",
                    ["https://cwe.mitre.org/data/definitions/538.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": len(_BACKUP_PATHS)},
                            evidence=evidence, findings=findings)


class CmsPackChecks(_Base):
    """Deterministic CMS/framework exposure probes."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        evidence, findings = [], []
        for path, marker, severity, title in _CMS_PROBES:
            r = await client.get(base + path)
            hit = r.status_code == 200 and marker.lower() in (r.text or "").lower()
            evidence.append(_ev(
                base + path, f"CMS probe {path}", (r.text or "")[:2000],
                {"status": r.status_code, "marker": marker, "hit": hit},
                severity if hit else "info", 65 if hit else 50))
            if hit:
                findings.append(_finding(
                    title, f"{path} returned an expected marker.", severity, 60,
                    base + path, "200", "Restrict or remove the exposed surface.",
                    ["https://cwe.mitre.org/data/definitions/200.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"probed": len(_CMS_PROBES)},
                            evidence=evidence, findings=findings)


class PiiSweepChecks(_Base):
    """Offline sweep of crawled URLs/bodies for PII and secrets."""

    rules = []

    async def run(self, ctx, client):
        evidence, findings = [], []
        seen: set[tuple[str, str]] = set()
        for row in ctx.db.list_crawl_urls(ctx.program_id, limit=2000):
            text = " ".join(str(row.get(k) or "") for k in
                            ("url", "dom_snapshot", "content_type", "error"))
            for kind, pattern, severity in _PII_RULES:
                for match in pattern.finditer(text):
                    key = (kind, match.group(0))
                    if key in seen:
                        continue
                    seen.add(key)
                    evidence.append(_ev(
                        str(row.get("url") or ctx.asset),
                        f"PII sweep {kind}",
                        match.group(0)[:200],
                        {"kind": kind}, severity, 60, "pii"))
                    findings.append(_finding(
                        f"Potential {kind} in crawled content",
                        f"A {kind} pattern was found in crawled data.", severity,
                        55, str(row.get("url") or ctx.asset), "200",
                        "Remove sensitive data from public responses.",
                        ["https://cwe.mitre.org/data/definitions/200.html"],
                        len(evidence) - 1))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"matches": len(seen)}, evidence=evidence,
                            findings=findings)


class TakeoverEnrichChecks(_Base):
    """Offline dangling-CNAME enrichment from DNS + cert SANs."""

    rules = []

    async def run(self, ctx, client):
        targets = [t["value"] for t in
                   ctx.db.list_targets(ctx.program_id, limit=500)]
        dns = ctx.db.list_dns_for_targets(targets, limit=5000)
        cnames = {r.get("name"): r.get("value") for r in dns
                  if r.get("record_type") == "CNAME"}
        resolved = {r.get("name") for r in dns
                    if r.get("record_type") in ("A", "AAAA")}
        evidence, findings = [], []
        for host, target in cnames.items():
            if target and target not in resolved and target not in cnames:
                evidence.append(_ev(
                    host, "dangling CNAME candidate", target,
                    {"cname": target}, "medium", 60, "takeover"))
                findings.append(_finding(
                    f"Dangling CNAME {host} -> {target}",
                    "The CNAME target has no A/AAAA record; possible takeover.",
                    "medium", 55, host, "350",
                    "Remove the stale CNAME or claim the target.",
                    ["https://cwe.mitre.org/data/definitions/350.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"cnames": len(cnames)}, evidence=evidence,
                            findings=findings)


class JwtAttackChecks(_Base):
    """Offline weak-HMAC cracking + untrusted header parameter checks."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        r = await client.get(base)
        evidence, findings = [], []
        seen: set[str] = set()
        for match in _JWT_RE.finditer(r.text or ""):
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)
            header_b64, payload_b64, sig_b64 = token.split(".", 2)
            try:
                header = json.loads(_b64(header_b64))
            except Exception:
                header = {}
            evidence.append(_ev(base, "JWT probe", token[:200],
                                {"alg": header.get("alg")}, "info", 50))
            for key in ("jku", "x5u", "kid"):
                if key in header:
                    findings.append(_finding(
                        f"JWT uses untrusted header '{key}'",
                        f"The token header carries '{key}', enabling SSRF/injection.",
                        "medium", 55, base, "345",
                        "Ignore untrusted header parameters during verification.",
                        ["https://cwe.mitre.org/data/definitions/345.html"],
                        len(evidence) - 1))
            if str(header.get("alg", "")).lower() in ("hs256", "hs384", "hs512"):
                for secret in _WEAK_SECRETS:
                    digest = hmac.new(secret.encode(), f"{header_b64}.{payload_b64}".encode(),
                                      hashlib.sha256).digest()
                    if base64.urlsafe_b64encode(digest).decode().rstrip("=") == sig_b64:
                        findings.append(_finding(
                            "JWT signed with a weak secret",
                            f"The HMAC secret was recovered ('{secret}').", "high",
                            80, base, "326",
                            "Use a long, random signing key.",
                            ["https://cwe.mitre.org/data/definitions/326.html"],
                            len(evidence) - 1))
                        break
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"tokens": len(seen)}, evidence=evidence,
                            findings=findings)


class SsrfDepthChecks(_Base):
    """Opt-in: cloud-metadata / protocol SSRF canary probes on URL params."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("ssrf-depth"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        base = f"https://{ctx.asset}/"
        marker = "kilo" + secrets.token_hex(4)
        canary = f"http://169.254.169.254/latest/meta-data/{marker}"
        evidence, findings = [], []
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=200):
            name = str(row.get("name") or "")
            if not _URL_PARAM_RE.search(name):
                continue
            url = str(row.get("endpoint") or base)
            try:
                r = await client.get(url, params={name: canary})
            except Exception as exc:
                evidence.append(_ev(url, "SSRF depth probe", str(exc)[:300],
                                    {"param": name, "error": str(exc)[:150]},
                                    "info", 50))
                continue
            reflected = marker in (r.text or "")
            evidence.append(_ev(url, "SSRF depth probe", (r.text or "")[:2000],
                                {"param": name, "status": r.status_code,
                                 "reflected": reflected},
                                "low" if reflected else "info",
                                70 if reflected else 50))
            if reflected:
                findings.append(_finding(
                    f"SSRF metadata reflection via '{name}'",
                    "A metadata canary was reflected by a URL parameter.", "high",
                    65, url, "918",
                    "Allowlist destinations; block link-local metadata.",
                    ["https://cwe.mitre.org/data/definitions/918.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": len(evidence)}, evidence=evidence,
                            findings=findings)


class DnsDeepChecks(_Base):
    """Opt-in: AXFR attempt against discovered nameservers (needs dnspython)."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("dns-deep"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        import importlib.util
        if importlib.util.find_spec("dns") is None:
            return ModuleOutput(status="skipped",
                                details={"reason": "dnspython not installed"})
        import dns.resolver
        from dns.query import axfr
        from dns.zone import from_xfr
        targets = [t["value"] for t in
                   ctx.db.list_targets(ctx.program_id, limit=50)]
        evidence, findings = [], []
        for host in targets:
            try:
                ns = await asyncio.to_thread(
                    lambda h=host: dns.resolver.resolve(h, "NS"))
            except Exception:
                continue
            for record in ns:
                server = str(record.target).rstrip(".")
                try:
                    zone = await asyncio.to_thread(
                        lambda s=server, h=host: from_xfr(axfr(s, h, timeout=5)))
                    if zone:
                        findings.append(_finding(
                            f"DNS zone transfer allowed from {server}",
                            f"AXFR against {server} for {host} succeeded.",
                            "high", 75, host, "350",
                            "Restrict AXFR to authorized secondaries.",
                            ["https://cwe.mitre.org/data/definitions/350.html"],
                            len(evidence)))
                except Exception:
                    pass
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"targets": len(targets)}, evidence=evidence,
                            findings=findings)


class StorageProbeChecks(_Base):
    """Opt-in: active public-bucket probing for discovered storage assets."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("storage-probe"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        evidence, findings = [], []
        names = set()
        for a in ctx.db.list_network_assets(ctx.program_id, limit=500):
            value = str(a.get("asset_value") or a.get("value") or "")
            if value:
                names.add(value.split(".")[0])
        for name in list(names)[:50]:
            for url in (f"https://s3.amazonaws.com/{name}",
                        f"https://storage.googleapis.com/{name}",
                        f"https://{name}.blob.core.windows.net"):
                try:
                    r = await client.get(url)
                except Exception:
                    continue
                public = r.status_code == 200 and "ListBucketResult" in (r.text or "")
                evidence.append(_ev(url, "storage probe", (r.text or "")[:1000],
                                    {"status": r.status_code, "public": public},
                                    "medium" if public else "info",
                                    70 if public else 50))
                if public:
                    findings.append(_finding(
                        f"Publicly listable bucket {name}",
                        f"{url} allows anonymous listing.", "high", 70, url, "284",
                        "Restrict bucket ACLs to authorized principals.",
                        ["https://cwe.mitre.org/data/definitions/284.html"],
                        len(evidence) - 1))
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"probed": len(names)}, evidence=evidence,
                            findings=findings)


class BizLogicChecks(_Base):
    """Opt-in: price/quantity/coupon tampering probes on discovered params."""

    rules = []

    _TAMPER = ("-1", "0", "999999", "1e309")

    async def run(self, ctx, client):
        if not _risky_enabled("biz-logic"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        targets = re.compile(r"(?i)(price|amount|total|qty|quantity|coupon|"
                             r"discount|balance|credit)")
        evidence, findings = [], []
        baseline = await client.get(f"https://{ctx.asset}/")
        base_len = len(baseline.text or "")
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=200):
            name = str(row.get("name") or "")
            if not targets.search(name):
                continue
            url = str(row.get("endpoint") or "")
            for value in self._TAMPER:
                try:
                    r = await client.get(url, params={name: value})
                except Exception:
                    continue
                diff = abs(len(r.text or "") - base_len) > 16
                evidence.append(_ev(url, "business logic probe",
                                    (r.text or "")[:1500],
                                    {"param": name, "value": value,
                                     "status": r.status_code, "diff": diff},
                                    "low" if diff else "info",
                                    60 if diff else 50))
                if r.status_code == 200 and diff:
                    findings.append(_finding(
                        f"Business logic tampering via '{name}'",
                        f"Parameter '{name}' accepted '{value}' with a changed result.",
                        "medium", 55, url, "840",
                        "Validate and clamp business-critical parameters server-side.",
                        ["https://cwe.mitre.org/data/definitions/840.html"],
                        len(evidence) - 1))
                    break
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": len(evidence)}, evidence=evidence,
                            findings=findings)


MODULES = [
    SecurityModule("openapi-ingest", "OpenAPI/Swagger ingestion", "1.0", [],
                   ["http"], "information-disclosure", ["subdomain"],
                   OpenApiIngestChecks()),
    SecurityModule("content-discovery", "Backup/source content discovery", "1.0",
                   [], ["http"], "misconfiguration", ["subdomain"],
                   ContentDiscoveryChecks()),
    SecurityModule("cms-pack", "CMS/framework exposure pack", "1.0", [], ["http"],
                   "misconfiguration", ["subdomain"], CmsPackChecks()),
    SecurityModule("pii-sweep", "PII / secret sweep (offline)", "1.0", [],
                   ["http"], "information-disclosure", ["subdomain"],
                   PiiSweepChecks()),
    SecurityModule("takeover-enrich", "Dangling-CNAME enrichment", "1.0", [],
                   ["http"], "takeover", ["subdomain"], TakeoverEnrichChecks()),
    SecurityModule("jwt-attacks", "JWT weak-secret / header attacks", "1.0", [],
                   ["http"], "cryptography", ["subdomain"], JwtAttackChecks()),
    SecurityModule("ssrf-depth", "SSRF metadata depth (opt-in)", "1.0", [],
                   ["http"], "injection", ["subdomain"], SsrfDepthChecks()),
    SecurityModule("dns-deep", "DNS AXFR (opt-in)", "1.0", [], ["dns"],
                   "misconfiguration", ["subdomain"], DnsDeepChecks()),
    SecurityModule("storage-probe", "Cloud storage exposure (opt-in)", "1.0", [],
                   ["http"], "misconfiguration", ["subdomain"],
                   StorageProbeChecks()),
    SecurityModule("biz-logic", "Business logic tampering (opt-in)", "1.0", [],
                   ["http"], "business-logic", ["subdomain"], BizLogicChecks()),
]