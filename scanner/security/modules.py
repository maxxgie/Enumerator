"""Security check modules V2.

Each module is independent, consumes the shared recon database, and emits
reusable evidence, findings, and recommendations.
"""

from __future__ import annotations

from typing import Any, cast

import asyncio
import json
import os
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
        set_cookies = r.headers.get_list("set-cookie")
        if set_cookies and not any("httponly" in c.lower() for c in set_cookies):
            out.findings.append(_finding(
                "Session cookie without HttpOnly",
                "A Set-Cookie header lacks HttpOnly.", "medium", 55, url,
                "1004", "Set HttpOnly and Secure on session cookies.",
                ["https://cwe.mitre.org/data/definitions/1004.html"], 0))
        if set_cookies and not any("secure" in c.lower() for c in set_cookies):
            out.findings.append(_finding(
                "Session cookie without Secure",
                "A Set-Cookie header lacks the Secure attribute.", "medium", 55,
                url, "614", "Set Secure so the cookie is only sent over TLS.",
                ["https://cwe.mitre.org/data/definitions/614.html"], 0))
        if set_cookies and not any("samesite" in c.lower() for c in set_cookies):
            out.findings.append(_finding(
                "Session cookie without SameSite",
                "A Set-Cookie header lacks the SameSite attribute.", "low", 50,
                url, "1275", "Set SameSite=Lax or Strict to reduce CSRF.",
                ["https://cwe.mitre.org/data/definitions/1275.html"], 0))
        for match in re.finditer(
                r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", body):
            header = match.group(0).split(".", 2)[0]
            try:
                padded = header + "=" * (-len(header) % 4)
                decoded = json.loads(
                    __import__("base64").urlsafe_b64decode(
                        padded.encode("ascii")).decode("utf-8", "replace"))
            except Exception:
                decoded = {}
            if str((decoded or {}).get("alg", "")).lower() == "none":
                out.findings.append(_finding(
                    "JWT accepts alg=none",
                    "A JWT with header alg=none was found; the verifier may "
                    "accept unsigned tokens.", "high", 70, url, "347",
                    "Pin accepted algorithms and reject 'none'.",
                    ["https://cwe.mitre.org/data/definitions/347.html"], 0))
                out.score += 30
                break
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
            # Credentialed read proof: a cookie-bearing cross-origin request that
            # is allowed to read the response is directly exploitable.
            rc = await client.get(url, headers={
                "Origin": "https://evil.example",
                "Cookie": "session=canary"})
            racao = rc.headers.get("access-control-allow-origin", "")
            racac = rc.headers.get("access-control-allow-credentials", "")
            evidence.append(_ev(
                url, "CORS credentialed read probe", json.dumps(dict(rc.headers)),
                {"acao": racao, "acac": racac}, "low", 70))
            if racao == "https://evil.example" and racac.lower() == "true":
                findings.append(_finding(
                    "Credentialed CORS cross-origin read",
                    "A cookie-bearing request from an arbitrary Origin is "
                    "allowed to read the response.", "high", 80, url, "942",
                    "Never reflect untrusted Origins with credentials.",
                    ["https://cwe.mitre.org/data/definitions/942.html"], 1))
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"acao": acao}, evidence=evidence,
                            findings=findings)


# --------------------------------------------------------------------------- #
# Additional real-bug checks (Tiers 1-3)
# --------------------------------------------------------------------------- #

def _ver_tuple(value: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", value or "")
    return tuple(int(p) for p in parts[:4]) or (0,)


def _risky_enabled(name: str) -> bool:
    """Opt-in gate for destabilising checks (default off).

    Env keys use underscores, e.g. ``ENUMERATOR_ENABLE_UPLOAD_XSS=1``.
    """
    key = f"ENUMERATOR_ENABLE_{name.upper().replace('-', '_')}"
    return os.environ.get(key) == "1"


# (name, fixed_version, cve, severity, description). A detected version strictly
# below fixed_version is treated as vulnerable. Conservative, well-known CVEs.
LIB_CVES: list[tuple[str, str, str, str, str]] = [
    ("jquery", "3.5.0", "CVE-2020-11022", "medium",
     "jQuery before 3.5.0 allows XSS via crafted HTML (CVE-2020-11022/11023)."),
    ("jquery", "1.9.0", "CVE-2012-6708", "medium",
     "jQuery before 1.9.0 is affected by selector XSS (CVE-2012-6708)."),
    ("bootstrap", "3.4.1", "CVE-2019-8331", "medium",
     "Bootstrap before 3.4.1/4.3.1 allows XSS in tooltip/popover (CVE-2019-8331)."),
    ("bootstrap", "4.3.1", "CVE-2019-8331", "medium",
     "Bootstrap before 4.3.1 allows XSS in tooltip/popover (CVE-2019-8331)."),
    ("angular", "1.8.0", "CVE-2019-14863", "medium",
     "AngularJS before 1.8.0 allows XSS via $sanitize (CVE-2019-14863)."),
    ("lodash", "4.17.21", "CVE-2021-23337", "high",
     "lodash before 4.17.21 allows command injection via template (CVE-2021-23337)."),
    ("lodash", "4.17.12", "CVE-2019-10744", "high",
     "lodash before 4.17.12 allows prototype pollution (CVE-2019-10744)."),
    ("next", "12.2.3", "CVE-2022-36445", "high",
     "Next.js before 12.2.3 allows auth bypass in middleware (CVE-2022-36445)."),
    ("express", "4.19.2", "CVE-2024-43796", "medium",
     "Express before 4.19.2 allows XSS via response.redirect (CVE-2024-43796)."),
]


class LibraryCveChecks(_Base):
    """Offline: map detected JS library versions to known CVEs."""

    rules = []

    async def run(self, ctx, client):
        evidence, findings = [], []
        seen: set[tuple[str, str]] = set()
        for lib in ctx.db.list_js_libraries(ctx.program_id, limit=5000):
            name = str(lib.get("name") or "").lower()
            version = str(lib.get("version") or "")
            if not name or not version:
                continue
            for cname, fixed, cve, severity, desc in LIB_CVES:
                if cname != name or (name, cve) in seen:
                    continue
                if _ver_tuple(version) and _ver_tuple(version) < _ver_tuple(fixed):
                    seen.add((name, cve))
                    evidence.append(_ev(
                        ctx.asset, f"vulnerable library {name} {version}", desc,
                        {"library": name, "version": version, "fixed": fixed,
                         "cve": cve}, severity, 80, "library-cve"))
                    findings.append(_finding(
                        f"Vulnerable {name} {version} ({cve})", desc, severity, 80,
                        ctx.asset, "", f"Upgrade {name} to >= {fixed}.",
                        [f"https://nvd.nist.gov/vuln/detail/{cve}"],
                        len(evidence) - 1))
        return ModuleOutput(status="completed", score=len(findings) * 20,
                            details={"vulnerable": len(findings)},
                            evidence=evidence, findings=findings)


class HostHeaderChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        marker = "kilo-host-" + secrets.token_hex(4) + ".example"
        evidence, findings = [], []
        for header in ("Host", "X-Forwarded-Host"):
            r = await client.get(base, headers={header: marker})
            body = r.text or ""
            reflected = marker in body or marker in json.dumps(dict(r.headers))
            evidence.append(_ev(
                base, f"{header} injection probe", body[:4000],
                {"header": header, "status": r.status_code,
                 "location": r.headers.get("location", ""),
                 "reflected": reflected},
                "low" if reflected else "info", 70 if reflected else 50))
            if reflected:
                findings.append(_finding(
                    f"{header} header reflected",
                    f"The {header} value was reflected in the response.",
                    "medium", 65, base, "644",
                    "Do not trust the Host header; use a fixed allowlist.",
                    ["https://cwe.mitre.org/data/definitions/644.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": 2}, evidence=evidence,
                            findings=findings)


class CrlfChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        marker = "kilo" + secrets.token_hex(4)
        inject = f"%0d%0aX-Injected-Header:{marker}"
        evidence, findings = [], []
        for path in (f"/{inject}", f"/?x={inject}"):
            r = await client.get(base + path)
            blob = json.dumps(dict(r.headers))
            injected = marker in blob
            evidence.append(_ev(
                base + path, "CRLF injection probe", blob[:4000],
                {"status": r.status_code, "injected": injected},
                "low" if injected else "info", 75 if injected else 50))
            if injected:
                findings.append(_finding(
                    "CRLF / header injection",
                    "A crafted parameter injected a response header.", "high",
                    70, base + path, "113",
                    "Strip CR/LF from user input before using it in headers.",
                    ["https://cwe.mitre.org/data/definitions/113.html"],
                    len(evidence) - 1))
                break
        return ModuleOutput(status="completed", score=30 if findings else 0,
                            details={"probed": 2}, evidence=evidence,
                            findings=findings)


class CacheDeceptionChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/"
        evidence, findings = [], []
        for suffix in (".css", ".js", ".png"):
            url = base + suffix
            await client.get(url)
            second = await client.get(url)
            age = second.headers.get("age", "")
            cache = second.headers.get("x-cache", "") or second.headers.get(
                "cf-cache-status", "")
            cached = age.isdigit() or bool(cache)
            sensitive = any(t in (second.text or "").lower()
                            for t in ("logout", "sign out", "account", "profile"))
            evidence.append(_ev(
                url, "cache deception probe", (second.text or "")[:2000],
                {"status": second.status_code, "age": age, "cache": cache,
                 "suffix": suffix, "sensitive": sensitive},
                "low" if (cached and sensitive) else "info",
                65 if (cached and sensitive) else 50))
            if cached and sensitive:
                findings.append(_finding(
                    "Web cache deception exposure",
                    f"A sensitive page is cached under {suffix}.", "medium", 60,
                    url, "525", "Send Cache-Control: private on dynamic pages.",
                    ["https://cwe.mitre.org/data/definitions/525.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": 3}, evidence=evidence,
                            findings=findings)


class GraphqlDepthChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        base = f"https://{ctx.asset}/graphql"
        evidence, findings = [], []
        r = await client.post(base, json={"query": "{__schema{queryType{name}}}"})
        intro = "__schema" in (r.text or "") and "queryType" in (r.text or "")
        evidence.append(_ev(base, "GraphQL introspection probe", (r.text or "")[:4000],
                            {"status": r.status_code, "introspection": intro},
                            "low" if intro else "info", 70 if intro else 50))
        if intro:
            findings.append(_finding(
                "GraphQL introspection enabled",
                "The schema is queryable via introspection.", "low", 60, base,
                "200", "Disable introspection in production.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))
        rb = await client.post(base, json={"query": "{ __kiloNoSuchField }"})
        sugg = "did you mean" in (rb.text or "").lower()
        evidence.append(_ev(base, "GraphQL field suggestion probe",
                            (rb.text or "")[:2000],
                            {"status": rb.status_code, "suggestion": sugg},
                            "low" if sugg else "info", 60 if sugg else 50))
        if sugg:
            findings.append(_finding(
                "GraphQL field suggestions leak schema",
                "Invalid fields return 'did you mean' suggestions.", "low", 55,
                base, "200", "Disable field suggestions in production.",
                ["https://cwe.mitre.org/data/definitions/200.html"],
                len(evidence) - 1))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"introspection": intro, "suggestion": sugg},
                            evidence=evidence, findings=findings)


class CsrfDeepChecks(_Base):
    """CSRF analysis over crawled forms/endpoints + cookie posture.

    Runs offline analysis by default; when an authenticated identity is
    available and ``csrf.state_changing`` is opted in, also performs the
    tokenless cross-origin canary probe with read-back verification.
    """

    rules = []

    async def run(self, ctx, client):
        from ..platform.vuln.csrf import CsrfEngine

        engine = CsrfEngine.for_program(
            ctx.db, ctx.program_id,
            {"csrf": {"state_changing": False}},
            transport=getattr(ctx, "transport", None))
        out = engine.analyze(limit=100, promote=False)
        evidence = [_ev(ctx.asset, "CSRF analysis",
                        json.dumps({"targets": out["targets"],
                                    "candidates": out["candidates"],
                                    "cookie_posture": out["cookie_posture"]},
                                   default=str)[:2000],
                        {"targets": out["targets"],
                         "candidates": out["candidates"]}, "info", 60)]
        findings = []
        for result in out["results"]:
            if result["status"] != "candidate":
                continue
            url = str(result["target"].get("url") or ctx.asset)
            findings.append(_finding(
                f"Potential CSRF at {url}",
                "; ".join(result["reasons"]),
                "medium", 50, url, "352",
                "Require an unpredictable CSRF token on state-changing "
                "requests and validate Origin/Referer; set SameSite=Lax/Strict.",
                ["https://cwe.mitre.org/data/definitions/352.html"], 0))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"targets": out["targets"],
                                     "candidates": out["candidates"],
                                     "cookie_posture": out["cookie_posture"]},
                            evidence=evidence, findings=findings)


class SamlOAuthDeepChecks(_Base):
    """OIDC discovery review + strict-oracle OAuth authorize probes.

    Opt-in (``ENUMERATOR_ENABLE_SAML_OAUTH=1``) because authorize probes
    are interactive. Candidates require Location-header proof (code/token
    issued despite missing PKCE/state, implicit token, attacker
    redirect_uri); discovery-only weaknesses are reported as config
    findings. SAML XSW probes live in
    ``scanner.platform.vuln.saml_oauth.SamlProbeEngine`` and need a
    captured legitimate SAMLResponse.
    """

    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("saml-oauth"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        from ..platform.vuln.saml_oauth import OAuthProbeEngine

        engine = OAuthProbeEngine.for_program(
            ctx.db, ctx.program_id, {},
            transport=getattr(ctx, "transport", None))
        evidence: list[dict] = []
        findings: list[dict] = []
        base = f"https://{ctx.asset}"
        try:
            config = await engine.fetch_discovery(base, client=client)
        except Exception as exc:
            return ModuleOutput(status="completed", score=0,
                                details={"error": str(exc)[:200]},
                                evidence=[_ev(ctx.asset, "OAuth discovery",
                                              str(exc)[:500], {}, "info", 50)])
        dfindings = config.get("_findings") or []
        auth_ep = config.get("authorization_endpoint")
        evidence.append(_ev(
            base, "OIDC discovery",
            json.dumps({"authorization_endpoint": auth_ep,
                        "response_types_supported": config.get("response_types_supported"),
                        "code_challenge_methods_supported":
                            config.get("code_challenge_methods_supported"),
                        "findings": dfindings}, default=str)[:2000],
            {"findings": dfindings}, "info", 60))
        for idx, f in enumerate(dfindings):
            findings.append(_finding(
                f"OAuth config: {f['type'].replace('_', ' ').title()}",
                f['detail'], f.get("severity", "medium"), 60,
                str(auth_ep or base), f.get("cwe", "287"),
                "Restrict response types to code flow with S256 PKCE, "
                "exact redirect_uri matching, and confidential clients.",
                ["https://cwe.mitre.org/data/definitions/287.html"], idx))
        details = {"discovery_findings": len(dfindings), "candidates": 0}
        if auth_ep:
            client_id = "enumerator-probe"
            registered = f"https://{ctx.asset}/callback"
            probe = await engine.probe_authorize(
                auth_ep, client_id, registered, authorized=True)
            details["candidates"] = len(probe.get("candidates") or [])
            evidence.append(_ev(
                auth_ep, "OAuth authorize probes",
                json.dumps(probe.get("results"), default=str)[:2000],
                {"results": probe.get("results")}, "info", 60))
            for r in probe.get("candidates") or []:
                findings.append(_finding(
                    f"OAuth flaw: {r['test'].replace('_', ' ').title()}",
                    r.get("reason", ""), "high", 85, auth_ep, "345",
                    "Enforce S256 PKCE, unpredictable state, exact "
                    "redirect_uri matching, and disable implicit flow.",
                    ["https://cwe.mitre.org/data/definitions/345.html"],
                    len(evidence) - 1))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details=details, evidence=evidence,
                            findings=findings)


class IdorScaleChecks(_Base):
    """Two-identity IDOR/BOLA/BFLA driver over the unified identity pool.

    When at least two authorized identities are available (via
    ``SecurityContext.identities`` or the stored auth stores), runs the real
    cross-object access tests (harvest object ids per identity, then replay
    one identity's object as another) plus vertical/BFLA checks, and emits
    findings for promoted candidates. Otherwise reports readiness.
    """

    rules = []

    async def run(self, ctx, client):
        names = [getattr(i, "name", "") for i in (ctx.identities or [])]
        if len(names) < 2:
            try:
                from ..platform.auth.identity import IdentityPool

                pool = ctx.identity_pool or IdentityPool(ctx.db, ctx.program_id)
                names = [i.name for i in pool.list_identities()]
            except Exception:
                names = [p.get("name", "") for p in
                         ctx.db.list_auth_profiles(ctx.program_id, limit=50)]
        if len(names) < 2:
            return ModuleOutput(
                status="skipped", score=0,
                details={"reason": "two authorized identities required",
                         "profiles": len(names)},
                evidence=[_ev(ctx.asset, "IDOR readiness",
                              "Add two authorized auth profiles to enable "
                              "automated cross-identity object testing.",
                              {"profiles": len(names)}, "info", 50)])
        findings: list[dict] = []
        evidence: list[dict] = []
        summary: dict[str, dict] = {}
        try:
            from ..platform.vuln.access_control import AccessTestingEngine

            engine = AccessTestingEngine.for_program(
                ctx.db, ctx.program_id,
                {"access": {"request_delay": 0, "max_profiles": len(names)}},
                transport=getattr(ctx, "transport", None))
            for kind in ("idor", "bola", "vertical"):
                out = await engine.run_tests(
                    kind, authorized=True, profile_names=list(names), limit=25)
                summary[kind] = {"candidate": out.get("candidate", 0),
                                 "negative": out.get("negative", 0),
                                 "skipped": out.get("skipped", 0)}
                for test in out.get("tests") or []:
                    if test.get("status") != "candidate":
                        continue
                    ev = test.get("evidence") or {}
                    idx = len(evidence)
                    evidence.append(_ev(
                        ctx.asset, f"{kind.upper()} candidate",
                        json.dumps({"kind": kind, "reason": ev.get("reason"),
                                    "target_object_id": ev.get("target_object_id"),
                                    "ownership": ev.get("ownership")},
                                   default=str)[:2000],
                        {"kind": kind, "test_id": test.get("id"),
                         "path": ev.get("path")}, "medium", 70))
                    findings.append(_finding(
                        f"{kind.upper()} at {ev.get('path') or ctx.asset}",
                        str(ev.get("reason") or "cross-identity access succeeded."),
                        "high" if kind in ("bola", "vertical") else "medium",
                        70, str(ev.get("path") or ctx.asset), "639",
                        "Enforce per-object/per-function authorization server-side; "
                        "never rely on client-supplied object ids.",
                        ["https://cwe.mitre.org/data/definitions/639.html"], idx))
            promoted = engine.promote_candidates(limit=50)
            summary["promoted"] = len(promoted.get("promoted") or [])
        except Exception as exc:  # keep the check non-fatal
            evidence.append(_ev(ctx.asset, "IDOR driver error", str(exc)[:500],
                                {"error": str(exc)[:200]}, "info", 50))
        return ModuleOutput(
            status="completed", score=10 if findings else 0,
            details={"profiles": names, "results": summary,
                     "candidates": len(findings)},
            evidence=evidence, findings=findings)


class RaceConditionChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("race"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        base = f"https://{ctx.asset}/"
        results = await asyncio.gather(
            *(client.get(base) for _ in range(10)), return_exceptions=True)
        statuses = [getattr(r, "status_code", 0) for r in results]
        errors = sum(1 for r in results if isinstance(r, Exception))
        evidence = [_ev(base, "race probe", json.dumps(statuses),
                        {"statuses": statuses, "errors": errors}, "info", 50)]
        findings = []
        if errors or any(s >= 500 for s in statuses):
            findings.append(_finding(
                "Inconsistent responses under concurrency",
                "Concurrent requests produced errors or 5xx responses.", "low",
                40, base, "362",
                "Serialize shared-state access; use locking/idempotency.",
                ["https://cwe.mitre.org/data/definitions/362.html"], 0))
        return ModuleOutput(status="completed", score=10 if findings else 0,
                            details={"statuses": statuses}, evidence=evidence,
                            findings=findings)


class RequestSmugglingChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("smuggling"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        base = f"https://{ctx.asset}/"
        marker = "kilo" + secrets.token_hex(4)
        headers = {"Content-Length": "6", "Transfer-Encoding": "chunked"}
        evidence, findings = [], []
        try:
            r = await client.request("POST", base, content=f"0\r\n\r\n{marker}",
                                     headers=headers)
            reflected = marker in (r.text or "")
            evidence.append(_ev(
                base, "CL.TE smuggling probe", (r.text or "")[:2000],
                {"status": r.status_code, "reflected": reflected}, "info", 50))
        except Exception as exc:
            evidence.append(_ev(base, "CL.TE smuggling probe", str(exc)[:500],
                                {"error": str(exc)[:200]}, "info", 50))
        return ModuleOutput(status="completed", score=0,
                            details={"probed": 1}, evidence=evidence,
                            findings=findings)


class WebSocketChecks(_Base):
    rules = []

    async def run(self, ctx, client):
        if not _risky_enabled("websocket"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})
        try:
            import websockets  # noqa: F401
        except Exception:
            return ModuleOutput(status="skipped",
                                details={"reason": "websockets not installed"})
        uri = f"wss://{ctx.asset}/"
        evidence, findings = [], []
        try:
            import websockets as ws
            async with ws.connect(uri, origin="https://evil.example",
                                  open_timeout=10) as conn:
                evidence.append(_ev(
                    uri, "WebSocket cross-origin handshake accepted",
                    "Handshake with a foreign Origin succeeded.",
                    {"origin": "https://evil.example"}, "low", 70))
                findings.append(_finding(
                    "WebSocket accepts cross-origin (CSWSH)",
                    "The WebSocket handshake accepted an untrusted Origin.",
                    "medium", 60, uri, "1385",
                    "Validate the Origin header on WebSocket upgrade.",
                    ["https://cwe.mitre.org/data/definitions/1385.html"], 0))
                del conn
        except Exception as exc:
            evidence.append(_ev(uri, "WebSocket probe", str(exc)[:500],
                                {"error": str(exc)[:200]}, "info", 50))
        return ModuleOutput(status="completed", score=20 if findings else 0,
                            details={"probed": 1}, evidence=evidence,
                            findings=findings)


_UPLOAD_REJECT_TOKENS = ("not allowed", "invalid file", "file extension",
                         "forbidden", "upload rejected", "rejected",
                         "unsupported file", "file type not allowed")

_UPLOAD_DANGEROUS_SUFFIXES = (
    ("upload_php", ".php", "application/x-httpd-php"),
    ("upload_phtml", ".phtml", "application/x-httpd-php"),
    ("upload_php5", ".php5", "application/x-httpd-php"),
    ("upload_upper", ".PHP", "application/x-httpd-php"),
    ("upload_double_txt_php", ".txt.php", "text/plain"),
    ("upload_double_php_txt", ".php.txt", "text/plain"),
    ("upload_aspx", ".aspx", "text/plain"),
    ("upload_jsp", ".jsp", "text/plain"),
)

_UPLOAD_PAGE_TOKENS = ("upload", "avatar", "profile", "import", "media",
                       "file", "attachment", "account", "edit", "new")


def _upload_rejected(status: int, body: str) -> bool:
    lowered = (body or "").lower()
    return status >= 400 or any(t in lowered for t in _UPLOAD_REJECT_TOKENS)


def _upload_accepted(status: int, body: str) -> bool:
    return 0 < status < 400 and not _upload_rejected(status, body)


def _upload_active_type(content_type: str) -> bool:
    lowered = (content_type or "").lower()
    return "html" in lowered or "svg" in lowered


def _upload_dangerous(filename: str) -> bool:
    from ..platform.vuln.vuln_research import DANGEROUS_UPLOAD_EXTS

    segments = (filename or "").lower().split(".")[1:]
    return any(s in DANGEROUS_UPLOAD_EXTS for s in segments)


def _upload_fetch_candidates(resp, endpoint: str, filename: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    def _add(value) -> None:
        if not value or not isinstance(value, str):
            return
        url = urljoin(endpoint, value.strip()).split("#", 1)[0]
        if url and url not in seen and len(out) < 6:
            seen.add(url)
            out.append(url)

    headers = getattr(resp, "headers", {}) or {}
    _add(headers.get("location", "") if hasattr(headers, "get") else "")
    body = getattr(resp, "text", "") or ""

    def _walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if isinstance(value, str) and (
                        value.startswith(("http://", "https://", "/"))
                        or filename.lower() in value.lower()
                        or str(key).lower() in ("url", "path", "file",
                                                 "location", "name")):
                    _add(value)
                _walk(value)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    try:
        _walk(json.loads(body))
    except Exception:
        pass
    for match in re.findall(r"https?://[^\s\"'<>\\]+", body):
        _add(match)
    for match in re.findall(r"/(?:uploads?|files|media|static)/[^\s\"'<>\\]+",
                            body):
        _add(match)
    return out


def _upload_probes(marker: str) -> list[dict]:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg">'
           f'<script>{marker}</script></svg>')
    html = (f"<html><head><title>{marker}</title></head>"
            f"<body><script>{marker}</script></body></html>")
    probes = [
        {"id": "benign_txt", "kind": "benign", "filename": f"{marker}.txt",
         "content_type": "text/plain", "content": marker},
        {"id": "upload_svg", "kind": "active", "filename": f"{marker}.svg",
         "content_type": "image/svg+xml", "content": svg},
        {"id": "upload_html", "kind": "active", "filename": f"{marker}.html",
         "content_type": "text/html", "content": html},
    ]
    for pid, suffix, ctype in _UPLOAD_DANGEROUS_SUFFIXES:
        probes.append({"id": pid, "kind": "dangerous",
                       "filename": f"{marker}{suffix}",
                       "content_type": ctype, "content": marker})
    return probes


class UploadXssChecks(_Base):
    """File-upload probes over discovered upload endpoints.

    Targets come from crawl forms with file inputs, file/upload parameter
    intel, and file-upload pages fetched live -- never a single hardcoded
    path (the historical ``/upload`` guess remains only as a last-resort
    fallback when nothing was discovered). Each target receives an inert
    benign upload first; active SVG/HTML payloads and dangerous-extension
    bypass names (marker content only) run only when the endpoint accepted
    something. Oracles mirror the vuln-research upload class: an active
    payload served back under an html/svg content type is stored XSS, and
    a dangerous extension echoed back (or retrievable) without rejection
    is an extension-validation bypass. The probe uploads files, so it is
    opt-in: enabled by ``ENUMERATOR_ENABLE_UPLOAD_XSS=1`` for full scans,
    or automatically when a run explicitly selects ``upload-xss`` (the
    GUI module button, a CLI/API check selection).
    """

    rules = []
    _MAX_TARGETS = 5
    _MAX_PAGES = 8
    _MAX_FETCHES = 4
    _FILE_NAME_TOKENS = ("file", "upload", "avatar", "image", "photo",
                         "picture", "document", "attachment", "media",
                         "import")
    _UPLOAD_PAGE_TOKENS = ("upload", "avatar", "profile", "import", "media",
                           "file", "attachment", "account", "edit", "new")

    async def run(self, ctx, client):
        explicit = list(getattr(ctx, "explicit_checks", []) or [])
        if not (_risky_enabled("upload-xss") or "upload-xss" in explicit):
            return ModuleOutput(status="skipped", details={
                "reason": "disabled",
                "hint": "set ENUMERATOR_ENABLE_UPLOAD_XSS=1 or run the "
                        "upload-xss check explicitly"})

        ident = ctx.primary_identity
        own_client = None
        if ident is None:
            pool = ctx.identity_pool
            if pool is None:
                try:
                    from ..platform.auth.identity import IdentityPool

                    pool = IdentityPool(ctx.db, ctx.program_id)
                except Exception:
                    pool = None
            if pool is not None:
                try:
                    pool_identities = list(pool.list_identities())
                except Exception:
                    pool_identities = []
                pool_identities.sort(
                    key=lambda i: 0 if getattr(i, "source", "") == "robust" else 1)
                ident = next((i for i in pool_identities
                              if getattr(i, "cookies", None)
                              or getattr(i, "headers", None)
                              or getattr(i, "tokens", None)), None)
                if ident is not None:
                    try:
                        await pool.ensure_session(ident)
                    except Exception:
                        pass
        auth_client = client
        if ident is not None and ident is not ctx.primary_identity and (
                getattr(ident, "cookies", None) or getattr(ident, "headers", None)
                or getattr(ident, "tokens", None)):
            try:
                auth_client = await ctx.client_for(ident)
                own_client = auth_client
            except Exception:
                auth_client = client

        evidence: list[dict] = []
        findings: list[dict] = []
        errors: list[dict] = []
        probed = 0
        asset_host = (ctx.asset or "").lower()
        try:
            targets = await self._discover_targets(ctx, auth_client, asset_host)
            summaries: list[dict] = []
            for target in targets:
                summary = await self._probe_target(
                    ctx, auth_client, asset_host, target,
                    evidence, findings, errors)
                probed += summary.pop("probed", 0)
                summaries.append(summary)
            details = {
                "probed": probed,
                "targets": summaries,
                "endpoints": len(summaries),
                "identity": getattr(ident, "name", "") if ident else "",
                "enabled_via": "env" if _risky_enabled("upload-xss") else "explicit",
                "errors": errors[:10],
            }
            return ModuleOutput(status="completed",
                                score=30 if findings else 0,
                                details=details, evidence=evidence,
                                findings=findings)
        finally:
            if own_client is not None:
                try:
                    await own_client.aclose()
                except Exception:
                    pass

    async def _discover_targets(self, ctx, auth_client, asset_host: str) -> list[dict]:
        from ..platform.auth.identity import _FormParser

        targets: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def _add_target(url, field, source, fields=None):
            if not url or len(targets) >= self._MAX_TARGETS:
                return
            if url.startswith("/"):
                url = f"https://{asset_host}{url}"
            parts = urlparse(url)
            if parts.scheme not in ("http", "https"):
                return
            if (parts.hostname or "").lower() != asset_host:
                return
            clean = url.split("#", 1)[0]
            clean_parts = urlparse(clean)
            key = (clean_parts.path, (field or "file").lower())
            if key in seen:
                return
            seen.add(key)
            targets.append({"url": clean, "field": field or "file",
                            "source": source, "fields": list(fields or [])})

        crawl_urls: list[str] = []
        url_by_id: dict = {}
        try:
            for row in ctx.db.list_crawl_urls(ctx.program_id, limit=2000):
                u = row.get("url") or ""
                if (urlparse(u).hostname or "").lower() != asset_host:
                    continue
                crawl_urls.append(u)
                url_by_id[row.get("id")] = u
        except Exception:
            pass

        def _form_target(page_url, form, source):
            fields = [f for f in (form.get("fields") or []) if isinstance(f, dict)]
            file_fields = [f.get("name") for f in fields
                           if (f.get("type") or "").lower() == "file"
                           and f.get("name")]
            if not file_fields:
                return
            action = form.get("action") or ""
            if action.startswith(("http://", "https://")):
                action_url = action
            elif page_url:
                action_url = urljoin(page_url, action) if action else page_url
            else:
                return
            _add_target(action_url, file_fields[0], source, fields)

        try:
            for f in ctx.db.list_crawl_forms(ctx.program_id, limit=500):
                _form_target(url_by_id.get(f.get("url_id")), f, "crawl-form")
        except Exception:
            pass

        try:
            for r in ctx.db.list_parameter_intel(ctx.program_id, limit=1000):
                endpoint = r.get("endpoint") or ""
                name = r.get("name") or ""
                category = (r.get("category") or "").lower()
                location = (r.get("location") or "").lower()
                lname = name.lower()
                relevant = (
                    category in ("upload", "file_path")
                    or location == "file"
                    or any(t in lname for t in self._FILE_NAME_TOKENS))
                method = (r.get("method") or "").upper()
                if relevant and method in ("POST", ""):
                    _add_target(endpoint, name or "file", "parameter-intel")
        except Exception:
            pass

        if len(targets) < self._MAX_TARGETS:
            queue: list[str] = []
            queued: set[str] = set()

            def _queue(url):
                clean = (url or "").split("#", 1)[0]
                if clean and clean not in queued:
                    if (urlparse(clean).hostname or "").lower() == asset_host:
                        queued.add(clean)
                        queue.append(clean)

            _queue(f"https://{ctx.asset}/")
            for u in crawl_urls:
                if any(t in urlparse(u).path.lower()
                       for t in self._UPLOAD_PAGE_TOKENS):
                    _queue(u)
            for path in ("/upload", "/avatar", "/profile", "/import",
                         "/media", "/files"):
                _queue(f"https://{ctx.asset}{path}")
            visited: set[str] = set()
            fetched = 0
            while queue and fetched < self._MAX_PAGES \
                    and len(targets) < self._MAX_TARGETS:
                page_url = queue.pop(0)
                if page_url in visited:
                    continue
                visited.add(page_url)
                try:
                    resp = await auth_client.get(page_url)
                except Exception:
                    continue
                if int(getattr(resp, "status_code", 0) or 0) >= 400:
                    continue
                fetched += 1
                parser = _FormParser()
                try:
                    parser.feed(getattr(resp, "text", "") or "")
                except Exception:
                    continue
                final_url = str(getattr(resp, "url", "") or page_url)
                for pf in parser.forms:
                    _form_target(final_url, pf, "live-form")
                for href in parser.links:
                    nxt = urljoin(final_url, href).split("#", 1)[0]
                    if any(t in urlparse(nxt).path.lower()
                           for t in self._UPLOAD_PAGE_TOKENS):
                        _queue(nxt)

        if not targets:
            _add_target(f"https://{ctx.asset}/upload", "file", "fallback")
        return targets

    async def _probe_target(self, ctx, auth_client, asset_host, target,
                            evidence, findings, errors) -> dict:
        url = target["url"]
        field = target["field"]
        data = {}
        for f in target.get("fields") or []:
            name = f.get("name") or ""
            if not name or name == field:
                continue
            if (f.get("type") or "").lower() in ("file", "submit", "button",
                                                  "checkbox", "radio", "image"):
                continue
            data[name] = f.get("value") or ""
        path = urlparse(url).path or url
        summary = {"url": url, "field": field, "source": target["source"],
                   "probed": 0, "accepted": False, "dangerous_accepted": []}
        accepted_any = False
        dangerous_hits: list[dict] = []
        for probe in _upload_probes("kilo" + secrets.token_hex(4)):
            if probe["kind"] == "dangerous" and not accepted_any:
                continue
            if probe["id"] == "upload_html" and not accepted_any:
                continue
            marker = probe["filename"].split(".", 1)[0]
            try:
                resp = await auth_client.post(
                    url,
                    files={field: (probe["filename"], probe["content"],
                                   probe["content_type"])},
                    data=data or None)
            except Exception as exc:
                errors.append({"endpoint": url, "probe_id": probe["id"],
                               "error": str(exc)[:200]})
                continue
            summary["probed"] += 1
            status = int(getattr(resp, "status_code", 0) or 0)
            body = getattr(resp, "text", "") or ""
            rejected = _upload_rejected(status, body)
            accepted = _upload_accepted(status, body)
            accepted_any = accepted_any or accepted
            fetch = None
            if probe["kind"] in ("active", "dangerous") and accepted:
                candidates = _upload_fetch_candidates(resp, url,
                                                      probe["filename"])
                if not candidates:
                    candidates = [
                        urljoin(f"https://{ctx.asset}/",
                                f"uploads/{probe['filename']}"),
                        urljoin(f"https://{ctx.asset}/",
                                f"upload/{probe['filename']}"),
                    ]
                for candidate in candidates[:self._MAX_FETCHES]:
                    try:
                        got = await auth_client.get(candidate)
                    except Exception:
                        continue
                    if int(getattr(got, "status_code", 0) or 0) >= 400:
                        continue
                    if marker not in (getattr(got, "text", "") or ""):
                        continue
                    ctype = ""
                    gheaders = getattr(got, "headers", {}) or {}
                    if hasattr(gheaders, "get"):
                        ctype = gheaders.get("content-type", "")
                    fetch = {"url": candidate,
                             "status": int(getattr(got, "status_code", 0) or 0),
                             "content_type": ctype,
                             "active": _upload_active_type(ctype)}
                    break
            ev_idx = len(evidence)
            evidence.append(_ev(
                url, f"upload probe {probe['id']} field={field}",
                body[:2000],
                {"probe_id": probe["id"], "kind": probe["kind"],
                 "field": field, "filename": probe["filename"],
                 "endpoint": url, "source": target["source"],
                 "status": status, "accepted": accepted,
                 "rejected": rejected,
                 "marker_in_response": marker in body,
                 "fetch_url": (fetch or {}).get("url", ""),
                 "fetch_status": (fetch or {}).get("status", 0),
                 "fetch_content_type": (fetch or {}).get("content_type", ""),
                 "fetch_active": bool((fetch or {}).get("active")),
                 "marker_in_fetch": fetch is not None,
                 "identity": getattr(ctx.primary_identity, "name", "")},
                "low" if (fetch or {}).get("active") else "info",
                75 if (fetch or {}).get("active") else 55))
            if probe["kind"] == "active" and fetch and fetch["active"]:
                label = "SVG" if probe["id"] == "upload_svg" else "HTML"
                findings.append(_finding(
                    f"Upload leads to stored XSS ({label}) at {path}",
                    f"An uploaded {label} file was served back from "
                    f"{fetch['url']} with active content type "
                    f"{fetch['content_type']!r} and the probe marker "
                    f"intact (upload-xss probe {probe['id']}).",
                    "high", 80, cast(str, fetch["url"]), "434",
                    "Force a safe Content-Type (and Content-Disposition) "
                    "for uploads and serve them from a separate origin.",
                    ["https://cwe.mitre.org/data/definitions/434.html"],
                    ev_idx,
                    "5.4/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"))
            elif probe["kind"] == "dangerous" and accepted:
                echoed = probe["filename"].lower() in body.lower()
                if echoed or fetch:
                    dangerous_hits.append({
                        "probe_id": probe["id"],
                        "filename": probe["filename"],
                        "evidence_index": ev_idx,
                        "fetch_url": (fetch or {}).get("url", ""),
                        "echoed": echoed})
        summary["accepted"] = accepted_any
        if dangerous_hits:
            summary["dangerous_accepted"] = [h["probe_id"] for h in dangerous_hits]
            names = ", ".join(h["filename"] for h in dangerous_hits)
            fetched = [h for h in dangerous_hits if h["fetch_url"]]
            findings.append(_finding(
                f"Dangerous upload extensions accepted at {path}",
                f"The upload endpoint accepted dangerous-extension "
                f"filenames without rejection ({names}); "
                f"{len(fetched)} were retrievable afterwards "
                f"(upload-xss probes: "
                f"{', '.join(h['probe_id'] for h in dangerous_hits)}).",
                "high" if fetched else "medium",
                75 if fetched else 65, url, "434",
                "Allowlist safe extensions server-side, validate content "
                "type against content, rename stored files, and serve "
                "uploads from a non-executable origin.",
                ["https://cwe.mitre.org/data/definitions/434.html"],
                dangerous_hits[0]["evidence_index"]))
        return summary


class StoredXssChecks(_Base):
    rules = []
    _MAX_FORMS = 8
    _MAX_FIELDS = 3
    _MAX_PAGES = 12
    _MAX_READBACK = 8
    _PAGE_TOKENS = ("snippet", "profile", "post", "comment", "message",
                    "compose", "edit", "entry", "note", "review", "newpost")
    _ACTION_SKIP = ("login", "signin", "sign-in", "register", "signup",
                    "sign-up", "logout", "resetbutton")
    _SKIP_SUBSTR = ("password", "oldpw", "passwd", "secret", "token",
                    "csrf", "authenticity")
    _SKIP_TYPES = ("password", "file", "submit", "button", "checkbox",
                   "radio", "hidden")

    async def run(self, ctx, client):
        from ..platform.auth.identity import _FormParser, _is_credential_change_form

        if not _risky_enabled("stored-xss"):
            return ModuleOutput(status="skipped", details={"reason": "disabled"})

        ident = ctx.primary_identity
        if ident is None and ctx.identity_pool is not None:
            try:
                pool_identities = list(ctx.identity_pool.list_identities())
            except Exception:
                pool_identities = []
            pool_identities.sort(
                key=lambda i: 0 if getattr(i, "source", "") == "robust" else 1)
            ident = next((i for i in pool_identities
                          if getattr(i, "cookies", None)
                          or getattr(i, "headers", None)
                          or getattr(i, "tokens", None)), None)
        if ident is None:
            return ModuleOutput(status="completed", score=0, details={
                "probed": 0, "reason": "no authenticated identity available"})
        if ctx.identity_pool is not None:
            try:
                await ctx.identity_pool.ensure_session(ident)
            except Exception:
                pass
        if not (getattr(ident, "cookies", None) or getattr(ident, "headers", None)
                or getattr(ident, "tokens", None)):
            return ModuleOutput(status="completed", score=0, details={
                "probed": 0,
                "reason": "identity has no auth material after session ensure"})

        own_client = None
        if ctx.primary_identity is ident:
            auth_client = client
        else:
            auth_client = await ctx.client_for(ident)
            own_client = auth_client

        evidence: list[dict] = []
        findings: list[dict] = []
        errors: list[dict] = []
        probed = 0
        attempted_fields = 0
        persisted_fields = 0
        asset_host = (ctx.asset or "").lower()
        try:
            crawl_urls: list[str] = []
            url_by_id: dict = {}
            try:
                for row in ctx.db.list_crawl_urls(ctx.program_id, limit=2000):
                    u = row.get("url") or ""
                    if (urlparse(u).hostname or "").lower() != asset_host:
                        continue
                    crawl_urls.append(u)
                    url_by_id[row.get("id")] = u
            except Exception:
                pass

            forms: list[dict] = []
            seen_forms: set = set()

            def _add_form(page_url, action, method, fields):
                if not page_url:
                    return
                action_url = urljoin(page_url, action) if action else page_url
                if (urlparse(action_url).hostname or "").lower() != asset_host:
                    return
                apath = urlparse(action_url).path.lower()
                if any(t in apath for t in self._ACTION_SKIP):
                    return
                flds = [f for f in (fields or []) if isinstance(f, dict)]
                has_pw = any((f.get("type") or "").lower() == "password"
                             for f in flds)
                form_like = {"action": action or "", "method": method or "GET",
                             "fields": flds}
                if has_pw and not _is_credential_change_form(form_like):
                    return
                key = (action_url.split("?")[0], (method or "GET").upper(),
                       tuple(f.get("name") for f in flds))
                if key in seen_forms:
                    return
                seen_forms.add(key)
                forms.append({"page_url": page_url, "action_url": action_url,
                              "method": (method or "GET").upper(),
                              "fields": flds})

            try:
                for f in ctx.db.list_crawl_forms(ctx.program_id, limit=500):
                    _add_form(url_by_id.get(f.get("url_id")),
                              f.get("action") or "", f.get("method") or "GET",
                              f.get("fields") or [])
            except Exception:
                pass

            live_pages = [u for u in crawl_urls
                          if any(t in urlparse(u).path.lower()
                                 for t in self._PAGE_TOKENS)]
            # Fetch token-matching pages and follow one hop of links to
            # form pages (e.g. a snippets list linking to the compose
            # form, or navigation linking to the profile editor): crawl
            # records alone often never reached the actual form page.
            queue = list(live_pages)
            visited: set[str] = set()
            fetched = 0
            while queue and fetched < self._MAX_PAGES:
                page_url = queue.pop(0)
                if page_url in visited:
                    continue
                visited.add(page_url)
                try:
                    resp = await auth_client.get(page_url)
                except Exception:
                    continue
                if resp.status_code >= 400:
                    continue
                fetched += 1
                parser = _FormParser()
                try:
                    parser.feed(resp.text or "")
                except Exception:
                    continue
                for pf in parser.forms:
                    _add_form(str(resp.url) or page_url, pf.get("action") or "",
                              pf.get("method") or "GET", pf.get("fields") or [])
                for href in parser.links:
                    nxt = urljoin(str(resp.url) or page_url, href).split("#", 1)[0]
                    if nxt in visited or nxt in queue:
                        continue
                    if (urlparse(nxt).hostname or "").lower() != asset_host:
                        continue
                    if any(t in urlparse(nxt).path.lower()
                           for t in self._PAGE_TOKENS):
                        queue.append(nxt)

            username = getattr(ident, "user_ref", "") or ""
            readback_urls: list[str] = []
            for u in crawl_urls:
                if (username and username in u) or \
                        "snippet" in urlparse(u).path.lower():
                    readback_urls.append(u)
            readback_urls = readback_urls[:self._MAX_READBACK]

            def _candidate_fields(form):
                out = []
                for f in form["fields"]:
                    name = f.get("name") or ""
                    lname = name.lower()
                    ftype = (f.get("type") or "text").lower()
                    if ftype in self._SKIP_TYPES:
                        continue
                    if any(s in lname for s in self._SKIP_SUBSTR):
                        continue
                    if ftype in ("text", "textarea", "email", "search", "url", ""):
                        out.append(name)
                    if len(out) >= self._MAX_FIELDS:
                        break
                return out

            # Credential-change (profile edit) forms require the account's
            # current password before any field update is accepted; fill
            # password fields with the identity's own password (a no-op
            # for new-password fields) so such forms are probed too.
            profile_password = ""
            if getattr(ident, "profile_id", None):
                try:
                    row = ctx.db.get_robust_auth_profile(
                        ctx.program_id, ident.profile_id)
                    profile_password = str((row or {}).get("password") or "")
                except Exception:
                    profile_password = ""

            async def _submit(form, fname, value):
                data = {}
                cred_change = _is_credential_change_form(form)
                for f in form["fields"]:
                    n = f.get("name") or ""
                    if not n:
                        continue
                    if n == fname:
                        data[n] = value
                    elif (f.get("value") or ""):
                        data[n] = f.get("value") or ""
                    elif cred_change and profile_password \
                            and (f.get("type") or "").lower() == "password":
                        data[n] = profile_password
                    else:
                        data[n] = ""
                if form["method"] == "GET":
                    return await auth_client.get(form["action_url"], params=data)
                return await auth_client.post(form["action_url"], data=data)

            async def _find_value(value, urls):
                seen = set()
                for u in urls:
                    if not u or u in seen:
                        continue
                    seen.add(u)
                    try:
                        r = await auth_client.get(u)
                    except Exception:
                        continue
                    if value in (r.text or ""):
                        return u
                return None

            payload_templates = (
                ("script", lambda m: f"<script>{m}</script>"),
                ("img_onerror", lambda m: f"<img src=x onerror=alert('{m}')>"),
                ("attr_onerror", lambda m: f"z' onerror='alert('{m}')"),
                ("svg_onload", lambda m: f'"><svg onload=alert(\'{m}\')>'),
            )

            for form in forms[:self._MAX_FORMS]:
                for fname in _candidate_fields(form):
                    attempted_fields += 1
                    try:
                        benign = f"enumcanary{secrets.token_hex(6)}"
                        resp = await _submit(form, fname, benign)
                        probed += 1
                        hit = None
                        if benign in (resp.text or ""):
                            hit = str(resp.url)
                        if not hit:
                            hit = await _find_value(
                                benign,
                                [form["page_url"], str(resp.url), *readback_urls])
                        if not hit:
                            continue
                        persisted_fields += 1
                        for kind, make in payload_templates:
                            marker = "kilo" + secrets.token_hex(4)
                            payload = make(marker)
                            try:
                                resp2 = await _submit(form, fname, payload)
                                probed += 1
                            except Exception as exc:
                                errors.append({"field": fname, "kind": kind,
                                               "error": str(exc)[:200]})
                                continue
                            hit2 = None
                            if payload in (resp2.text or ""):
                                hit2 = str(resp2.url)
                            if not hit2:
                                hit2 = await _find_value(
                                    payload,
                                    [hit, form["page_url"], str(resp2.url),
                                     *readback_urls])
                            if not hit2:
                                continue
                            evidence.append(_ev(
                                hit2,
                                f"Stored '{kind}' payload via {fname} rendered verbatim",
                                payload,
                                {"field": fname, "action": form["action_url"],
                                 "payload_kind": kind,
                                 "identity": getattr(ident, "name", "")},
                                "high", 75))
                            findings.append(_finding(
                                f"Stored XSS via {fname} at {form['action_url']}",
                                "Authenticated stored payload is rendered "
                                "verbatim on a victim-viewable page.",
                                "high", 75, hit2, "79",
                                "Encode stored output per output context "
                                "(HTML, attribute, script) on every render.",
                                ["https://cwe.mitre.org/data/definitions/79.html"],
                                len(evidence) - 1,
                                "5.4/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"))
                            break
                    except Exception as exc:
                        errors.append({"field": fname,
                                       "action": form["action_url"],
                                       "error": str(exc)[:200]})
        finally:
            if own_client is not None:
                try:
                    await own_client.aclose()
                except Exception:
                    pass
        return ModuleOutput(
            status="completed", score=30 if findings else 0,
            details={"probed": probed, "forms": len(forms),
                     "fields_attempted": attempted_fields,
                     "fields_persisted": persisted_fields,
                     "identity": getattr(ident, "name", ""),
                     "errors": errors[:10]},
            evidence=evidence, findings=findings)


class ReflectedXssChecks(_Base):
    """Classic reflected XSS over discovered GET parameters.

    Reuses the payload-aware oracle from :class:`VulnResearchEngine`
    (payload selection, request materialization, ``_evaluate``): a finding
    requires the attack payload's own syntax (e.g. ``<b>marker</b>``) to be
    reflected verbatim while the benign-marker negative control does not
    reproduce attack syntax. Marker-only reflection from an echoing
    parameter is therefore *not* a finding. Probes are bounded (GET/query
    only, sensitive names skipped, per-asset cap) and run on the scan's
    primary-identity client, so authenticated reflections are covered.
    """

    rules = []
    _MAX_PARAMS = 20
    _SENSITIVE = {"password", "passwd", "pwd", "pw", "secret", "token",
                  "csrf", "_token", "csrf_token", "authenticity_token",
                  "api_key", "apikey", "session", "sessionid"}
    _SKIP_SUBSTR = ("password", "passwd", "secret", "token", "csrf")

    async def run(self, ctx, client):
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

        from ..platform.vuln.vuln_lifecycle import CandidateDiscovery
        from ..platform.vuln.vuln_research import VulnResearchEngine, detect_context

        def _resp(r):
            return {"status": r.status_code, "headers": dict(r.headers),
                    "body": r.text or "",
                    "body_size": len(getattr(r, "content", b"") or b"")}

        evidence: list[dict] = []
        findings: list[dict] = []
        errors: list[dict] = []
        skipped = 0
        probed = 0
        try:
            candidates = list(CandidateDiscovery(
                ctx.db, ctx.program_id).iter_parameters(limit=5000))
        except Exception as exc:
            return ModuleOutput(
                status="completed", score=0,
                details={"probed": 0, "error": str(exc)[:200]},
                evidence=[_ev(ctx.asset, "Reflected XSS parameter discovery",
                              str(exc)[:500], {}, "info", 50)])
        engine = VulnResearchEngine(db=ctx.db, program_id=ctx.program_id, cfg={})
        marker = engine._marker()
        asset_host = (ctx.asset or "").lower()
        seen_keys: set[tuple[str, str, str]] = set()
        for cand in candidates:
            if probed >= self._MAX_PARAMS:
                break
            endpoint = cand.endpoint or ""
            parts = urlsplit(endpoint)
            loc = (cand.location or "query").lower()
            name = cand.name or ""
            lname = name.lower()
            if (parts.scheme not in ("http", "https")
                    or (parts.hostname or "").lower() != asset_host
                    or (cand.method or "GET").upper() != "GET"
                    or loc not in ("query", "form", "")
                    or lname in self._SENSITIVE
                    or any(s in lname for s in self._SKIP_SUBSTR)):
                skipped += 1
                continue
            dedupe_key = ((parts.hostname or "").lower(), parts.path,
                          lname)
            if dedupe_key in seen_keys:
                skipped += 1
                continue
            seen_keys.add(dedupe_key)
            try:
                query = [(k, v) for k, v in parse_qsl(
                    parts.query, keep_blank_values=True) if k != name]
                baseline_url = urlunsplit(
                    (parts.scheme, parts.netloc, parts.path,
                     urlencode(query), parts.fragment))
                baseline = _resp(await client.get(baseline_url))
                context = detect_context(baseline.get("body") or "", name)
                if context not in ("html", "attr", "js", "url", "unknown"):
                    context = "unknown"
                payloads = engine._payloads("xss", context, "safe", marker)
                probed += 1
                worst = None
                for payload in payloads:
                    value = str(payload["value"])
                    url, _req_body, headers = engine._build_request(
                        endpoint, name, "GET", None, value, "query")
                    probe = _resp(await client.get(url, headers=headers))
                    result = engine._evaluate(
                        "xss", baseline, marker, str(payload["id"]), probe,
                        payload_value=value)
                    evidence.append(_ev(
                        url, f"Reflected XSS probe {payload['id']} param={name}",
                        (probe.get("body") or "")[:4000],
                        {"param": name, "payload_id": payload["id"],
                         "context": context,
                         "syntax_seen": result.get("syntax_seen", False),
                         "marker_seen": result.get("marker_seen", False),
                         "triggered": result.get("triggered", False),
                         "status": probe.get("status")}, "info", 60))
                    if result.get("triggered"):
                        worst = (payload, result, url, len(evidence) - 1)
                if worst is None:
                    continue
                negative = engine._negative_control("xss", marker)
                neg_url, _neg_body, neg_headers = engine._build_request(
                    endpoint, name, "GET", None, str(negative["value"]), "query")
                neg_result = engine._evaluate(
                    "xss", baseline, marker, "negative_control",
                    _resp(await client.get(neg_url, headers=neg_headers)),
                    payload_value=[str(p["value"]) for p in payloads])
                if neg_result.get("triggered"):
                    continue
                payload, result, url, ev_idx = worst
                findings.append(_finding(
                    f"Reflected XSS via {name} at {parts.path or endpoint}",
                    f"Attack payload syntax for parameter '{name}' was "
                    f"reflected unescaped (context={context}, "
                    f"payload_id={payload['id']}, syntax_seen=true) while "
                    "the benign-marker negative control did not reproduce "
                    "attack syntax.",
                    "medium", 70, url, "79",
                    "Contextually encode reflected output (HTML, attribute, "
                    "or JS context) and validate input; deploy a CSP as "
                    "defense-in-depth.",
                    ["https://cwe.mitre.org/data/definitions/79.html"],
                    ev_idx,
                    "6.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"))
            except Exception as exc:
                errors.append({"param": name, "endpoint": endpoint,
                               "error": str(exc)[:200]})
                continue
        return ModuleOutput(
            status="completed", score=30 if findings else 0,
            details={"probed": probed, "skipped": skipped,
                     "candidates": len(candidates), "errors": errors[:10]},
            evidence=evidence, findings=findings)


class NSTakeoverChecks(_Base):
    """NS Delegation Takeover Detection.
    
    Checks if subdomains have NS records pointing to nameservers that may be
    vulnerable to delegation takeover (expired domains, misconfigured zones, etc.).
    """
    rules = []

    async def run(self, ctx, client):
        # Query NS records for the asset
        import dns.exception
        import dns.resolver
        
        evidence, findings = [], []
        asset = ctx.asset
        
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 5.0
            resolver.lifetime = 10.0
            
            # Query NS records
            ns_answers = resolver.resolve(asset, "NS")
            ns_records = [str(r.target).rstrip(".") for r in ns_answers]
            
            if not ns_records:
                evidence.append(_ev(
                    f"dns://{asset}", "No NS records found", "",
                    {"ns_records": []}, "info", 50))
                return ModuleOutput(status="completed", score=0,
                                    details={"ns_records": []},
                                    evidence=evidence)
            
            # Check for known vulnerable NS patterns
            vulnerable_providers = {
                "aws": ["awsdns-", "ns-*.awsdns-"],
                "cloudflare": ["cloudflare.com"],
                "azure": ["azure-dns.com"],
                "gcp": ["google.com", "googledomains.com"],
                "dnsmadeeasy": ["dnsmadeeasy.com"],
                "dyn": ["dyn.com"],
                "ultradns": ["ultradns.com"],
                "ns1": ["nsone.net"],
            }
            
            delegation_issues = []
            for ns in ns_records:
                ns_lower = ns.lower()
                for provider, patterns in vulnerable_providers.items():
                    for pattern in patterns:
                        pattern_clean = pattern.replace("*", "").replace(".", "")
                        if pattern_clean in ns_lower:
                            # This NS points to a known provider
                            # Check if we can detect delegation issues
                            # In a real implementation, we'd query the NS directly
                            delegation_issues.append({
                                "nameserver": ns,
                                "provider": provider,
                                "pattern": pattern
                            })
            
            evidence.append(_ev(
                f"dns://{asset}", "NS delegation check", "",
                {"ns_records": ns_records, "delegation_issues": delegation_issues},
                "info" if not delegation_issues else "low", 70))
            
            score = 0
            if delegation_issues:
                score = 30
                findings.append(_finding(
                    "NS delegation to known provider - manual verification needed",
                    f"Subdomain {asset} uses NS records pointing to {', '.join(set(i['provider'] for i in delegation_issues))}. "
                    "Verify the zone is properly configured in the provider's DNS management.",
                    "low", 50, f"dns://{asset}", "300",
                    "Ensure DNS zones are properly configured and delegated.",
                    ["https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"],
                    len(evidence) - 1))
                
                # Check for potential dangling delegation
                # (This would require querying the NS directly which is more complex)
                findings.append(_finding(
                    "Potential NS delegation takeover",
                    f"Subdomain {asset} delegates to external nameservers. "
                    "If the zone is removed from the provider but NS records remain, "
                    "an attacker could claim the zone.",
                    "medium", 40, f"dns://{asset}", "300",
                    "Remove stale NS records when decommissioning zones. "
                    "Monitor NS delegations for unauthorized changes.",
                    ["https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration",
                     "https://blog.detectify.com/2016/10/24/hostile-subdomain-takeover-using-herokugithubdesk-more/"],
                    len(evidence) - 1))
            
            return ModuleOutput(
                status="completed",
                score=score,
                details={"ns_records": ns_records, "delegation_issues": delegation_issues},
                evidence=evidence,
                findings=findings
            )
            
        except dns.exception.DNSException as exc:
            evidence.append(_ev(
                f"dns://{asset}", "NS query failed", str(exc)[:500],
                {"error": str(exc)[:200]}, "info", 50))
            return ModuleOutput(status="completed", score=0,
                                details={"error": str(exc)[:200]},
                                evidence=evidence)
        except Exception as exc:
            evidence.append(_ev(
                f"dns://{asset}", "NS delegation check error", str(exc)[:500],
                {"error": str(exc)[:200]}, "info", 50))
            return ModuleOutput(status="completed", score=0,
                                details={"error": str(exc)[:200]},
                                evidence=evidence)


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
    SecurityModule("library-cve", "Known-vulnerable JS libraries", "1.0", [],
                   ["http"], "vulnerable-dependency", ["subdomain"],
                   LibraryCveChecks()),
    SecurityModule("hostheader", "Host header injection", "1.0", [], ["http"],
                   "injection", ["subdomain"], HostHeaderChecks()),
    SecurityModule("crlf", "CRLF / header injection", "1.0", [], ["http"],
                   "injection", ["subdomain"], CrlfChecks()),
    SecurityModule("cache-deception", "Web cache deception", "1.0", [], ["http"],
                   "misconfiguration", ["subdomain"], CacheDeceptionChecks()),
    SecurityModule("graphql-depth", "GraphQL introspection & suggestions", "1.0",
                   [], ["http"], "information-disclosure", ["subdomain"],
                   GraphqlDepthChecks()),
    SecurityModule("idor-scale", "IDOR/BOLA readiness (two identities)", "1.0",
                   [], ["http"], "authorization", ["subdomain"], IdorScaleChecks()),
    SecurityModule("csrf-deep", "CSRF token/SameSite analysis", "1.0",
                   [], ["http"], "csrf", ["subdomain"], CsrfDeepChecks()),
    SecurityModule("saml-oauth-deep", "OAuth discovery + flow probes (opt-in)", "1.0",
                   [], ["http"], "saml-oauth", ["subdomain"], SamlOAuthDeepChecks()),
    SecurityModule("race", "Race condition probe (opt-in)", "1.0", [], ["http"],
                   "concurrency", ["subdomain"], RaceConditionChecks()),
    SecurityModule("smuggling", "Request smuggling probe (opt-in)", "1.0", [],
                   ["http"], "injection", ["subdomain"], RequestSmugglingChecks()),
    SecurityModule("websocket", "WebSocket CSWSH probe (opt-in)", "1.0", [], ["http"],
                   "authorization", ["subdomain"], WebSocketChecks()),
    SecurityModule("upload-xss", "Upload stored-XSS and dangerous-extension probe (opt-in)", "1.1", [], ["http"],
                   "injection", ["subdomain"], UploadXssChecks()),
    SecurityModule("reflected-xss", "Reflected XSS probe (discovered GET parameters)", "1.0",
                   [], ["http"], "injection", ["subdomain"], ReflectedXssChecks()),
    SecurityModule("stored-xss", "Authenticated stored-XSS probe (opt-in)", "1.0",
                   [], ["http"], "injection", ["subdomain"], StoredXssChecks()),
    SecurityModule("ns-takeover", "NS delegation takeover detection", "1.0", [], ["dns"],
                   "takeover", ["subdomain"], NSTakeoverChecks()),
]