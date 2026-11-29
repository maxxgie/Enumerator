"""Security check modules V2.

Each module is independent, consumes the shared recon database, and emits
reusable evidence, findings, and recommendations.
"""

from __future__ import annotations

import asyncio
import json
import re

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