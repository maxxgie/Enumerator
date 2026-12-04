"""Security check modules V2.

Each module is independent, consumes the shared recon database, and emits
reusable evidence, findings, and recommendations.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import string
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

from .engine import ModuleOutput, SecurityContext, SecurityModule

COMMON_RULES = [
    {"id": "headers-missing", "title": "Missing security header",
     "description": "A recommended security header is absent.",
     "severity": "low", "remediation": "Add the header at the edge or app server.",
     "cwe": "693", "cvss": "3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    {"id": "tls-weak", "title": "Weak TLS configuration",
     "description": "TLS parameters fall below current guidance.",
     "severity": "medium", "remediation": "Disable legacy protocols and weak ciphers.",
     "cwe": "326", "cvss": "3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"},
]


def _ev(url: str, description: str, raw: str = "", parsed: dict | None = None,
        severity: str = "informational", confidence: int = 50,
        source: str = "security") -> dict:
    return {"url": url, "description": description, "raw_data": raw[:20000],
            "parsed_data": parsed or {}, "severity": severity,
            "confidence": confidence, "source": source}


def _finding(title: str, description: str, severity: str = "low",
             confidence: int = 60, endpoint: str = "", cwe: str = "",
             remediation: str = "", references: list[str] | None = None,
             evidence_index: int = 0, cvss: str = "") -> dict:
    return {"title": title, "description": description, "severity": severity,
            "confidence": confidence, "endpoint": endpoint, "cwe": cwe,
            "cvss": cvss, "remediation": remediation,
            "references": references or [], "evidence_index": evidence_index}


class _Base:
    rules = COMMON_RULES

    async def run(self, ctx: SecurityContext, client) -> ModuleOutput:
        raise NotImplementedError


class AuthChecks(_Base):
    async def run(self, ctx, client):
        url = f"https://{ctx.asset}/"
        r = await client.get(url)
        body = r.text
        low = body.lower()
        ev = _ev(url, "authentication surface response", body,
                 {"status": r.status_code}, "info", 60)
        out = ModuleOutput(status="completed", score=0,
                           details={"status": r.status_code}, evidence=[ev])
        if "password" in low or "login" in low:
            out.score += 20
            out.details["login_surface"] = True
        if "mfa" not in low and "totp" not in low and "two-factor" not in low:
            out.findings.append(_finding(
                "MFA indicator not detected",
                "The response did not expose multi-factor authentication indicators.",
                "low", 40, url, "308", "Require MFA for privileged accounts.",
                ["https://cwe.mitre.org/data/definitions/308.html"], 0))
            out.recommendations.append({"title": "Enable MFA",
                                        "body": "Require MFA for all accounts.",
                                        "priority": "medium"})
        if re.search(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", body):
            out.findings.append(_finding(
                "JWT exposed in response body",
                "A JWT-shaped token was found in the authentication response.",
                "high", 70, url, "522", "Do not return tokens in HTML bodies.",
                ["https://cwe.mitre.org/data/definitions/522.html"], 0))
            out.score += 30
        cookies = [c.split("=", 1)[0] for c in r.headers.get_list("set-cookie")]
        out.details["cookies"] = cookies
        if cookies and not any("httponly" in c.lower() for c in
                               r.headers.get_list("set-cookie")):
            out.findings.append(_finding(
                "Session cookie without HttpOnly",
                "A Set-Cookie header lacks HttpOnly.", "medium", 55, url,
                "1004", "Set HttpOnly and Secure on session cookies.",
                ["https://cwe.mitre.org/data/definitions/1004.html"], 0))
        return out


class AuthzChecks(_Base):
    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        paths = ["/admin", "/administrator", "/dashboard", "/api", "/internal"]
        evidence, findings = [], []
        for i, path in enumerate(paths):
            r = await client.get(base + path)
            evidence.append(_ev(base + path, f"authorization probe {path}",
                                r.text[:4000], {"status": r.status_code},
                                "info", 50))
            if r.status_code == 200 and path in ("/admin", "/administrator",
                                                 "/internal"):
                findings.append(_finding(
                    f"Administrative interface reachable at {path}",
                    "A protected administrative path returned HTTP 200.",
                    "medium", 60, base + path, "285",
                    "Restrict administrative interfaces by authentication and network policy.",
                    ["https://cwe.mitre.org/data/definitions/285.html"], i))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": len(paths)}, evidence=evidence,
                            findings=findings)


class MisconfigChecks(_Base):
    async def run(self, ctx, client):
        base = f"https://{ctx.asset}"
        paths = ["/.git/config", "/.env", "/backup.zip", "/debug",
                 "/phpinfo.php", "/server-status", "/.DS_Store"]
        evidence, findings = [], []
        for i, path in enumerate(paths):
            r = await client.get(base + path)
            evidence.append(_ev(base + path, f"misconfiguration probe {path}",
                                r.text[:4000], {"status": r.status_code},
                                "info", 50))
            if r.status_code == 200 and len(r.text) > 20:
                findings.append(_finding(
                    f"Exposed sensitive path {path}",
                    "A sensitive path returned content.", "high", 65,
                    base + path, "538", "Remove or restrict the path.",
                    ["https://cwe.mitre.org/data/definitions/538.html"], i))
        r = await client.get(base + "/")
        if "index of /" in r.text.lower():
            findings.append(_finding(
                "Directory listing enabled", "The root returned a directory index.",
                "medium", 60, base + "/", "548", "Disable directory listing.",
                ["https://cwe.mitre.org/data/definitions/548.html"], 0))
        allow = r.headers.get("allow", "")
        if allow:
            evidence.append(_ev(base + "/", "Allow header", allow,
                                {"allow": allow}, "info", 50))
            if any(m in allow for m in ("PUT", "DELETE", "TRACE")):
                findings.append(_finding(
                    "Unsafe HTTP methods advertised",
                    f"Allow header advertises {allow}.", "medium", 55,
                    base + "/", "650", "Disable unused HTTP methods.",
                    ["https://cwe.mitre.org/data/definitions/650.html"], 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": len(paths)}, evidence=evidence,
                            findings=findings)


# --------------------------------------------------------------------------- #
# MisconfigLifecycle — Spec 40: Security Misconfiguration Lifecycle Integration
# --------------------------------------------------------------------------- #

MISCONFIG_PATHS = [
    "/.git/config", "/.env", "/backup.zip", "/debug",
    "/phpinfo.php", "/server-status", "/.DS_Store",
    "/.git/", "/.svn/", "/.hg/", "/.bzr/",
    "/config.php", "/config.json", "/config.yaml", "/config.yml",
    "/web.config", "/.htaccess", "/.htpasswd",
    "/wp-config.php", "/.env.local", "/.env.production",
    "/backup/", "/backups/", "/dump.sql", "/database.sql",
    "/phpinfo/", "/info.php", "/test.php", "/debug.php",
    "/server-status/", "/server-info/", "/status/",
    "/.well-known/", "/robots.txt", "/sitemap.xml",
    "/api-docs/", "/swagger/", "/graphql",
    "/actuator/", "/health/", "/metrics/",
    "/console/", "/adminer/", "/phpmyadmin/",
]


def _random_path() -> str:
    """Generate a random path for negative control testing."""
    suffix = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12))
    return f"/__scanner_negctrl_{suffix}/"


@dataclass
class MisconfigCandidate:
    """A misconfiguration candidate derived from discovery."""
    path: str
    endpoint: str
    method: str = "GET"
    source: str = "discovery"
    check_type: str = "sensitive_path"


class MisconfigLifecycle:
    """
    Misconfiguration checks integrated with Spec 37 vulnerability lifecycle.

    Consumes discovered endpoints, materializes requests for sensitive paths,
    normalizes responses, runs negative controls, and validates findings
    using the standard validation pipeline.
    """

    def __init__(self, db, program_id: int, asset: str, client, base_url: str):
        self.db = db
        self.program_id = program_id
        self.asset = asset
        self.client = client
        self.base_url = base_url

        # Import Spec 37 lifecycle services
        from ..platform.vuln.vuln_lifecycle import (
            CandidateDiscovery,
            LifecycleContext,
            RequestMaterializer,
            ResponseNormalizer,
            ValidationStandard,
        )

        self.discovery = CandidateDiscovery(db, program_id)
        self.materializer = RequestMaterializer()
        self.normalizer = ResponseNormalizer()
        self.validation = ValidationStandard()
        self.context = LifecycleContext(db, program_id)

    async def run(self) -> ModuleOutput:
        """Execute misconfig lifecycle checks."""
        evidence = []
        findings = []

        # 1. Get discovered endpoints to target checks at real paths
        endpoints = list(self.discovery.iter_endpoints(limit=2000))

        # 2. Build target paths: discovered paths + fixed sensitive paths
        target_paths = self._build_target_paths(endpoints)

        # 3. Get baseline response for negative control
        baseline_response = await self._get_baseline()
        baseline_normalized = self.normalizer.normalize(baseline_response)

        # 4. Test each target path
        for target in target_paths:
            result = await self._test_path(target, baseline_normalized)
            if result:
                evidence.extend(result.get("evidence", []))
                findings.extend(result.get("findings", []))

        # 5. Check root for directory listing and unsafe methods
        root_result = await self._check_root(baseline_normalized)
        if root_result:
            evidence.extend(root_result.get("evidence", []))
            findings.extend(root_result.get("findings", []))

        score = len(findings) * 10
        return ModuleOutput(
            status="completed", score=score,
            details={"targets_tested": len(target_paths)},
            evidence=evidence, findings=findings
        )

    def _build_target_paths(self, endpoints: list[dict]) -> list[MisconfigCandidate]:
        """Build target paths from discovered endpoints and fixed sensitive paths."""
        candidates = []
        seen_paths = set()

        # Add paths from discovered endpoints
        for ep in endpoints:
            url = ep.get("url") or ep.get("path") or ""
            if not url:
                continue
            parsed = urlparse(url)
            path = parsed.path or "/"
            if path not in seen_paths:
                seen_paths.add(path)
                candidates.append(MisconfigCandidate(
                    path=path, endpoint=url, method=ep.get("method", "GET"),
                    source="discovery", check_type="discovered_path"))

        # Add fixed sensitive paths relative to base
        for path in MISCONFIG_PATHS:
            if path not in seen_paths:
                seen_paths.add(path)
                candidates.append(MisconfigCandidate(
                    path=path, endpoint=urljoin(self.base_url, path),
                    method="GET", source="fixed", check_type="sensitive_path"))

        return candidates

    async def _get_baseline(self) -> dict:
        """Get baseline response from a random negative control path."""
        neg_path = _random_path()
        neg_url = urljoin(self.base_url, neg_path)
        try:
            r = await self.client.get(neg_url)
            return {
                "status": r.status_code,
                "headers": dict(r.headers),
                "body": r.text,
                "body_size": len(r.text),
            }
        except Exception:
            return {"status": 404, "headers": {}, "body": "", "body_size": 0}

    async def _test_path(self, target: MisconfigCandidate,
                         baseline_normalized: dict) -> dict | None:
        """Test a single path with normalization and negative control."""
        try:
            # Materialize request
            from ..platform.vuln.vuln_lifecycle import Candidate
            candidate = Candidate(
                name=target.path, location="path",
                endpoint=target.endpoint, method=target.method)
            req = self.materializer.materialize(candidate, "",
                                                base_url=self.base_url)

            # Execute request
            r = await self.client.request(req["method"], req["url"],
                                          headers=req["headers"])
            response = {
                "status": r.status_code,
                "headers": dict(r.headers),
                "body": r.text,
                "body_size": len(r.text),
            }

            # Normalize
            normalized = self.normalizer.normalize(response)

            # Differential comparison
            differential = self._has_differential(normalized, baseline_normalized)

            # Negative control: also test a random path on same endpoint
            neg_response = await self._negative_control(target.endpoint)
            neg_normalized = self.normalizer.normalize(neg_response)
            negative_triggered = self._has_differential(neg_normalized, baseline_normalized)

            # Validate
            validation = self.validation.classify(
                differential=differential, negative_triggered=negative_triggered)

            evidence = self._make_evidence(target, response, normalized,
                                           validation, neg_normalized)

            findings = []
            if validation["status"] == "candidate":
                findings.append(self._make_finding(target, validation, normalized))

            return {"evidence": evidence, "findings": findings}

        except Exception:
            return None

    async def _negative_control(self, endpoint: str) -> dict:
        """Run negative control on a random path at the same endpoint."""
        neg_path = _random_path()
        parsed = urlparse(endpoint)
        neg_url = urljoin(f"{parsed.scheme}://{parsed.netloc}", neg_path)
        try:
            r = await self.client.get(neg_url)
            return {
                "status": r.status_code,
                "headers": dict(r.headers),
                "body": r.text,
                "body_size": len(r.text),
            }
        except Exception:
            return {"status": 404, "headers": {}, "body": "", "body_size": 0}

    def _has_differential(self, normalized: dict, baseline: dict) -> bool:
        """Check if normalized response differs significantly from baseline."""
        if normalized.get("status") != baseline.get("status"):
            return True
        if normalized.get("body_sha256") != baseline.get("body_sha256"):
            return True
        # Check for meaningful content differences
        body = normalized.get("body", "")
        base_body = baseline.get("body", "")
        return bool(len(body) > 20 and len(base_body) < 20)

    def _make_evidence(self, target: MisconfigCandidate, response: dict,
                       normalized: dict, validation: dict,
                       neg_normalized: dict) -> list[dict]:
        """Create standardized evidence record."""
        return [_ev(
            target.endpoint, f"misconfig lifecycle probe {target.check_type}",
            response.get("body", "")[:4000],
            {
                "status": response.get("status"),
                "normalized_status": normalized.get("status"),
                "normalized_body_sha256": normalized.get("body_sha256"),
                "validation": validation,
                "negative_control_status": neg_normalized.get("status"),
                "negative_control_body_sha256": neg_normalized.get("body_sha256"),
                "check_type": target.check_type,
                "source": target.source,
            },
            "info" if validation["status"] == "clear" else "low",
            70 if validation["status"] == "candidate" else 50,
        )]

    def _make_finding(self, target: MisconfigCandidate, validation: dict,
                      normalized: dict) -> dict:
        """Create a standardized finding."""
        severity = "high" if target.check_type == "sensitive_path" else "medium"
        cwe = "538" if target.check_type == "sensitive_path" else "548"
        title = f"Exposed sensitive path {target.path}"
        desc = "A sensitive path returned content with differential vs baseline and clean negative control."
        if target.check_type == "discovered_path":
            title = f"Discovered path returns content {target.path}"
            desc = "A discovered path returns content that differs from baseline."

        return _finding(
            title, desc, severity, 65, target.endpoint, cwe,
            "Remove or restrict the path.",
            ["https://cwe.mitre.org/data/definitions/538.html"], 0)

    async def _check_root(self, baseline_normalized: dict) -> dict | None:
        """Check root for directory listing and unsafe Allow methods."""
        try:
            r = await self.client.get(self.base_url + "/")
            response = {
                "status": r.status_code,
                "headers": dict(r.headers),
                "body": r.text,
                "body_size": len(r.text),
            }
            normalized = self.normalizer.normalize(response)

            differential = self._has_differential(normalized, baseline_normalized)
            neg_response = await self._negative_control(self.base_url + "/")
            neg_normalized = self.normalizer.normalize(neg_response)
            negative_triggered = self._has_differential(neg_normalized, baseline_normalized)

            validation = self.validation.classify(
                differential=differential, negative_triggered=negative_triggered)

            evidence = [_ev(
                self.base_url + "/", "misconfig lifecycle root check",
                r.text[:4000],
                {
                    "status": r.status_code,
                    "normalized_status": normalized.get("status"),
                    "validation": validation,
                    "allow_header": r.headers.get("allow", ""),
                },
                "info", 60)]

            findings = []

            # Directory listing
            if "index of /" in r.text.lower() and validation["status"] == "candidate":
                findings.append(_finding(
                    "Directory listing enabled",
                    "The root returned a directory index with differential vs baseline.",
                    "medium", 60, self.base_url + "/", "548",
                    "Disable directory listing.",
                    ["https://cwe.mitre.org/data/definitions/548.html"], 0))

            # Unsafe Allow methods
            allow = r.headers.get("allow", "")
            if allow and any(m in allow for m in ("PUT", "DELETE", "TRACE")):
                if validation["status"] == "candidate":
                    findings.append(_finding(
                        "Unsafe HTTP methods advertised",
                        f"Allow header advertises {allow}.",
                        "medium", 55, self.base_url + "/", "650",
                        "Disable unused HTTP methods.",
                        ["https://cwe.mitre.org/data/definitions/650.html"], 1))

            return {"evidence": evidence, "findings": findings} if (evidence or findings) else None

        except Exception:
            return None


class DisclosureChecks(_Base):
    async def run(self, ctx, client):
        url = f"https://{ctx.asset}/"
        r = await client.get(url)
        body = r.text
        evidence = [_ev(url, "information disclosure response", body,
                        {"status": r.status_code}, "info", 50)]
        findings = []
        server = r.headers.get("server", "")
        if server:
            findings.append(_finding(
                "Server banner disclosed", f"Server header exposes {server}.",
                "low", 50, url, "200", "Suppress version banners.",
                ["https://cwe.mitre.org/data/definitions/200.html"], 0))
        for pattern, label in ((r"Traceback \(most recent call last\)", "stack trace"),
                               (r"/[A-Za-z]:\\[A-Za-z]", "internal path"),
                               (r"(?i)debug\s*[:=]\s*true", "debug flag")):
            if re.search(pattern, body):
                findings.append(_finding(
                    f"{label.title()} exposed", f"A {label} was found in the response.",
                    "medium", 60, url, "209", "Disable debug output in production.",
                    ["https://cwe.mitre.org/data/definitions/209.html"], 0))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"server": server}, evidence=evidence,
                            findings=findings)


class HeadersChecks(_Base):
    expected = {
        "strict-transport-security": "HSTS",
        "x-frame-options": "X-Frame-Options",
        "x-content-type-options": "X-Content-Type-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
        "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
        "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
        "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    }

    async def run(self, ctx, client):
        url = f"https://{ctx.asset}/"
        r = await client.get(url)
        headers = {k.lower(): v for k, v in r.headers.items()}
        evidence = [_ev(url, "security headers", json.dumps(headers),
                        headers, "info", 60)]
        findings, missing = [], []
        for key, label in self.expected.items():
            if key not in headers:
                missing.append(label)
        if missing:
            findings.append(_finding(
                "Missing security headers",
                "Missing: " + ", ".join(missing), "low", 60, url, "693",
                "Add the missing headers at the edge.", None, 0))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"missing": missing}, evidence=evidence,
                            findings=findings)


class TLSChecks(_Base):
    async def run(self, ctx, client):
        from ..verify import tls
        data = await asyncio.to_thread(tls.analyze, ctx.asset, 10.0)
        evidence = [_ev(f"tls://{ctx.asset}", "TLS analysis",
                        json.dumps(data, default=str), data,
                        "info" if data.get("ok") else "low", 70,
                        "tls")]
        findings = []
        if data.get("ok") and data.get("protocol") in ("TLSv1", "TLSv1.1"):
            findings.append(_finding(
                "Legacy TLS protocol", f"Negotiated {data['protocol']}.",
                "medium", 65, ctx.asset, "327", "Disable TLS 1.0/1.1.",
                ["https://cwe.mitre.org/data/definitions/327.html"], 0))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"ok": data.get("ok")}, evidence=evidence,
                            findings=findings)


class CSPChecks(_Base):
    async def run(self, ctx, client):
        url = f"https://{ctx.asset}/"
        r = await client.get(url)
        csp = r.headers.get("content-security-policy", "")
        evidence = [_ev(url, "CSP header", csp, {"csp": csp},
                        "info" if csp else "low", 60)]
        findings, score = [], 0
        if not csp:
            findings.append(_finding(
                "Missing Content-Security-Policy",
                "No CSP header was returned.", "medium", 60, url, "693",
                "Deploy a restrictive CSP.", None, 0))
        else:
            low = csp.lower()
            if "unsafe-inline" in low or "unsafe-eval" in low or "*" in low:
                findings.append(_finding(
                    "Weak CSP directives",
                    "CSP contains unsafe-inline, unsafe-eval, or wildcard sources.",
                    "medium", 60, url, "693", "Remove unsafe directives.",
                    None, 0))
                score = 40
        return ModuleOutput(status="completed", score=score,
                            details={"csp": csp}, evidence=evidence,
                            findings=findings)


class CORSChecks(_Base):
    async def run(self, ctx, client):
        url = f"https://{ctx.asset}/"
        r = await client.get(url, headers={"Origin": "https://evil.example"})
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "")
        evidence = [_ev(url, "CORS response", json.dumps(dict(r.headers)),
                        {"acao": acao, "acac": acac}, "info", 60)]
        findings = []
        if acao == "*" and acac.lower() == "true":
            findings.append(_finding(
                "CORS wildcard with credentials",
                "Access-Control-Allow-Origin is * with credentials enabled.",
                "high", 75, url, "942", "Echo only trusted origins.",
                ["https://cwe.mitre.org/data/definitions/942.html"], 0))
        elif acao == "https://evil.example":
            findings.append(_finding(
                "CORS origin reflection", "Arbitrary Origin was reflected.",
                "high", 70, url, "942", "Allowlist trusted origins.",
                ["https://cwe.mitre.org/data/definitions/942.html"], 0))
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"acao": acao}, evidence=evidence,
                            findings=findings)


MODULES = [
    SecurityModule("auth", "Authentication checks", "2.0", [], ["http"],
                   "authentication", ["subdomain"], AuthChecks()),
    SecurityModule("authz", "Authorization checks", "2.0", [], ["http"],
                   "authorization", ["subdomain"], AuthzChecks()),
    SecurityModule("misconfig", "Misconfiguration checks", "2.0", [], ["http"],
                   "misconfiguration", ["subdomain"], MisconfigChecks()),
    SecurityModule("misconfig-lifecycle", "Misconfiguration lifecycle checks (Spec 40)", "1.0", [],
                   ["http"], "misconfiguration", ["subdomain"], None),
    SecurityModule("disclosure", "Information disclosure checks", "2.0", [],
                   ["http"], "disclosure", ["subdomain"], DisclosureChecks()),
    SecurityModule("headers", "Security headers", "2.0", [], ["http"],
                   "headers", ["subdomain"], HeadersChecks()),
    SecurityModule("tls", "TLS checks", "2.0", [], ["tls"],
                   "cryptography", ["subdomain"], TLSChecks()),
    SecurityModule("csp", "CSP analysis", "2.0", [], ["http"],
                   "headers", ["subdomain"], CSPChecks()),
    SecurityModule("cors", "CORS analysis", "2.0", [], ["http"],
                   "authorization", ["subdomain"], CORSChecks()),
]