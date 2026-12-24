"""Email provider subdomain takeover detection."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass
class EmailProviderFingerprint:
    """Fingerprint for an email provider that can be taken over."""
    name: str
    cname_patterns: list[str]
    mx_patterns: list[str]
    txt_patterns: list[str]
    error_signatures: list[str]
    takeover_indicators: list[str]


EMAIL_PROVIDERS: dict[str, EmailProviderFingerprint] = {
    "google_workspace": EmailProviderFingerprint(
        name="Google Workspace",
        cname_patterns=[r"ghs\.googlehosted\.com", r"googlemail\.l\.google\.com"],
        mx_patterns=[r"aspmx\.l\.google\.com", r"alt\d+\.aspmx\.l\.google\.com", r"mx\.google\.com"],
        txt_patterns=[r"google-site-verification=", r"v=spf1 include:_spf\.google\.com"],
        error_signatures=[
            "The requested URL was not found on this server",
            "404. That's an error",
            "No such app",
            "The page you requested was not found",
        ],
        takeover_indicators=[
            "google.com/a/",
            "admin.google.com",
            "Not found",
            "domain not found",
        ],
    ),
    "microsoft_365": EmailProviderFingerprint(
        name="Microsoft 365 / Exchange Online",
        cname_patterns=[r"outlook\.com", r"mail\.protection\.outlook\.com", r"autodiscover\.outlook\.com"],
        mx_patterns=[r".*\.mail\.protection\.outlook\.com"],
        txt_patterns=[r"MS=", r"v=spf1 include:spf\.protection\.outlook\.com"],
        error_signatures=[
            "The page can't be found",
            "404 - File or directory not found",
            "No such organization",
            "Domain not found",
        ],
        takeover_indicators=[
            "portal.office.com",
            "admin.microsoft.com",
            "domain not found",
            "organization not found",
        ],
    ),
    "zoho_mail": EmailProviderFingerprint(
        name="Zoho Mail",
        cname_patterns=[r"zmverify\.zoho\.com", r"business\.zoho\.com", r"mail\.zoho\.com"],
        mx_patterns=[r"mx\.zoho\.com", r"mx2\.zoho\.com", r"mx3\.zoho\.com"],
        txt_patterns=[r"v=spf1 include:zoho\.com"],
        error_signatures=[
            "The domain is not registered",
            "Domain not found",
            "404 - Page not found",
        ],
        takeover_indicators=[
            "admin.zoho.com",
            "mailadmin.zoho.com",
            "domain not registered",
        ],
    ),
    "proton_mail": EmailProviderFingerprint(
        name="Proton Mail",
        cname_patterns=[r"protonmail\.ch", r"mail\.proton\.me"],
        mx_patterns=[r"mail\.proton\.me", r"protonmail\.ch"],
        txt_patterns=[r"protonmail-verification="],
        error_signatures=[
            "Domain not found",
            "404 Not Found",
        ],
        takeover_indicators=[
            "mail.proton.me",
            "domain not found",
        ],
    ),
    "fastmail": EmailProviderFingerprint(
        name="Fastmail",
        cname_patterns=[r"mail\.messagingengine\.com", r"www\.fastmail\.com"],
        mx_patterns=[r"in1-smtp\.messagingengine\.com", r"in2-smtp\.messagingengine\.com"],
        txt_patterns=[r"v=spf1 include:spf\.messagingengine\.com"],
        error_signatures=[
            "Unknown domain",
            "Domain not found",
            "404 Not Found",
        ],
        takeover_indicators=[
            "fastmail.com",
            "unknown domain",
        ],
    ),
    "mailgun": EmailProviderFingerprint(
        name="Mailgun",
        cname_patterns=[r"mailgun\.org", r"m\.mailgun\.org"],
        mx_patterns=[r"mxa\.mailgun\.org", r"mxb\.mailgun\.org"],
        txt_patterns=[r"v=spf1 include:mailgun\.org"],
        error_signatures=[
            "Domain not found",
            "Unrecognized domain",
            "404 Not Found",
        ],
        takeover_indicators=[
            "app.mailgun.com",
            "domain not found",
        ],
    ),
    "sendgrid": EmailProviderFingerprint(
        name="SendGrid",
        cname_patterns=[r"sendgrid\.net", r"u\d+\.w\.sendgrid\.net"],
        mx_patterns=[r"sendgrid\.net"],
        txt_patterns=[r"v=spf1 include:sendgrid\.net"],
        error_signatures=[
            "Domain not found",
            "The domain does not exist",
            "404 Not Found",
        ],
        takeover_indicators=[
            "app.sendgrid.com",
            "domain does not exist",
        ],
    ),
    "amazon_ses": EmailProviderFingerprint(
        name="Amazon SES",
        cname_patterns=[r"amazonses\.com", r"email-smtp\..*\.amazonaws\.com"],
        mx_patterns=[r"email-smtp\..*\.amazonaws\.com"],
        txt_patterns=[r"amazonses", r"v=spf1 include:amazonses\.com"],
        error_signatures=[
            "The configuration set was not found",
            "Configuration set does not exist",
        ],
        takeover_indicators=[
            "console.aws.amazon.com/ses",
            "configuration set not found",
        ],
    ),
    "mailchimp": EmailProviderFingerprint(
        name="Mailchimp Transactional (Mandrill)",
        cname_patterns=[r"mandrillapp\.com", r"mailchimp\.com"],
        mx_patterns=[r"mandrillapp\.com"],
        txt_patterns=[r"v=spf1 include:servers\.mcsv\.net"],
        error_signatures=[
            "Domain not found",
            "Unknown domain",
            "404 Not Found",
        ],
        takeover_indicators=[
            "mandrillapp.com",
            "mailchimp.com",
            "domain not found",
        ],
    ),
    "postmark": EmailProviderFingerprint(
        name="Postmark",
        cname_patterns=[r"pm\.mtasv\.net", r"postmarkapp\.com"],
        mx_patterns=[r"pm\.mtasv\.net"],
        txt_patterns=[r"v=spf1 include:spf\.postmarkapp\.com"],
        error_signatures=[
            "Domain not found",
            "Unknown domain",
        ],
        takeover_indicators=[
            "postmarkapp.com",
            "domain not found",
        ],
    ),
    "office365_atlas": EmailProviderFingerprint(
        name="Office 365 (Atlas/legacy)",
        cname_patterns=[r"atlas\.office365\.com", r"msa\.office365\.com"],
        mx_patterns=[r".*\.mail\.protection\.outlook\.com"],
        txt_patterns=[r"v=spf1 include:spf\.protection\.outlook\.com"],
        error_signatures=[
            "The page can't be found",
            "404 - File or directory not found",
        ],
        takeover_indicators=[
            "portal.office.com",
            "domain not found",
        ],
    ),
    "rackspace_email": EmailProviderFingerprint(
        name="Rackspace Email",
        cname_patterns=[r"emailsrvr\.com", r"webmail\.rackspace\.com"],
        mx_patterns=[r"mx1\.emailsrvr\.com", r"mx2\.emailsrvr\.com"],
        txt_patterns=[r"v=spf1 include:emailsrvr\.com"],
        error_signatures=[
            "Domain not found",
            "Unknown domain",
        ],
        takeover_indicators=[
            "apps.rackspace.com",
            "domain not found",
        ],
    ),
    "godaddy_email": EmailProviderFingerprint(
        name="GoDaddy Email / Microsoft 365",
        cname_patterns=[r"secureserver\.net", r"email\.secureserver\.net"],
        mx_patterns=[r"smtp\.secureserver\.net", r"mailstore1\.secureserver\.net"],
        txt_patterns=[r"v=spf1 include:secureserver\.net"],
        error_signatures=[
            "Domain not found",
            "This domain is not configured",
        ],
        takeover_indicators=[
            "email.secureserver.net",
            "domain not configured",
        ],
    ),
    "namecheap_email": EmailProviderFingerprint(
        name="Namecheap Private Email",
        cname_patterns=[r"mail\.namecheap\.com", r"privateemail\.com"],
        mx_patterns=[r"mx1\.privateemail\.com", r"mx2\.privateemail\.com"],
        txt_patterns=[r"v=spf1 include:spf\.privateemail\.com"],
        error_signatures=[
            "Domain not found",
            "No such domain",
        ],
        takeover_indicators=[
            "privateemail.com",
            "domain not found",
        ],
    ),
    "titan_email": EmailProviderFingerprint(
        name="Titan Email",
        cname_patterns=[r"titan\.email", r"mail\.titan\.email"],
        mx_patterns=[r"mx\.titan\.email"],
        txt_patterns=[r"v=spf1 include:spf\.titan\.email"],
        error_signatures=[
            "Domain not found",
            "404 Not Found",
        ],
        takeover_indicators=[
            "titan.email",
            "domain not found",
        ],
    ),
    "yandex_mail": EmailProviderFingerprint(
        name="Yandex Mail",
        cname_patterns=[r"domain\.yandex\.net", r"mail\.yandex\.com"],
        mx_patterns=[r"mx\.yandex\.net"],
        txt_patterns=[r"v=spf1 include:_spf\.yandex\.net"],
        error_signatures=[
            "Domain not found",
            "Домен не найден",
        ],
        takeover_indicators=[
            "connect.yandex.ru",
            "domain not found",
        ],
    ),
    "mail_ru": EmailProviderFingerprint(
        name="Mail.ru Business",
        cname_patterns=[r"biz\.mail\.ru", r"mail\.ru"],
        mx_patterns=[r"mx\.mail\.ru", r"mx2\.mail\.ru"],
        txt_patterns=[r"v=spf1 include:_spf\.mail\.ru"],
        error_signatures=[
            "Domain not found",
            "Домен не найден",
        ],
        takeover_indicators=[
            "biz.mail.ru",
            "domain not found",
        ],
    ),
}


def detect_email_provider(dns_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect email providers from DNS records."""
    results = []

    # Group records by type
    cnames = [r for r in dns_records if r.get("type") == "CNAME"]
    mx_records = [r for r in dns_records if r.get("type") == "MX"]
    txt_records = [r for r in dns_records if r.get("type") == "TXT"]

    for provider_id, fp in EMAIL_PROVIDERS.items():
        matches: dict[str, list[dict[str, Any]]] = {"cname": [], "mx": [], "txt": []}
        confidence = 0

        # Check CNAME
        for cname in cnames:
            target = cname.get("value", "").lower()
            for pattern in fp.cname_patterns:
                if re.search(pattern, target, re.IGNORECASE):
                    matches["cname"].append(cname)
                    confidence += 30

        # Check MX
        for mx in mx_records:
            target = mx.get("value", "").lower()
            for pattern in fp.mx_patterns:
                if re.search(pattern, target, re.IGNORECASE):
                    matches["mx"].append(mx)
                    confidence += 30

        # Check TXT
        for txt in txt_records:
            value = txt.get("value", "").lower()
            for pattern in fp.txt_patterns:
                if re.search(pattern, value, re.IGNORECASE):
                    matches["txt"].append(txt)
                    confidence += 20

        if matches["cname"] or matches["mx"] or matches["txt"]:
            results.append({
                "provider_id": provider_id,
                "provider_name": fp.name,
                "confidence": min(confidence, 100),
                "matches": matches,
                "fingerprint": fp,
            })

    return results


def check_takeover_via_http(provider_id: str, domain: str, http_body: str, status_code: int) -> dict[str, Any]:
    """Check if an email provider subdomain can be taken over via HTTP response."""
    fp = EMAIL_PROVIDERS.get(provider_id)
    if not fp:
        return {"vulnerable": False, "reason": "Unknown provider"}

    body_lower = http_body.lower()
    indicators_found = []

    for indicator in fp.takeover_indicators:
        if indicator.lower() in body_lower:
            indicators_found.append(indicator)

    for error in fp.error_signatures:
        if error.lower() in body_lower:
            indicators_found.append(f"error: {error}")

    vulnerable = len(indicators_found) > 0 and status_code in (404, 403, 410, 500, 502, 503)

    return {
        "vulnerable": vulnerable,
        "provider": fp.name,
        "domain": domain,
        "status_code": status_code,
        "indicators_found": indicators_found,
        "confidence": 90 if vulnerable else 10,
    }


async def verify_email_takeover(ctx, client, domain: str, provider_id: str) -> dict[str, Any]:
    """Verify email provider takeover by checking web endpoints."""
    fp = EMAIL_PROVIDERS.get(provider_id)
    if not fp:
        return {"verified": False, "reason": "Unknown provider"}

    # Common admin/verification URLs for each provider
    verification_paths = {
        "google_workspace": [
            f"https://admin.google.com/ac/domain/{domain}",
            f"https://www.google.com/a/{domain}",
        ],
        "microsoft_365": [
            f"https://portal.office.com/{domain}",
            f"https://admin.microsoft.com/AdminPortal/Home#/domains/{domain}",
        ],
        "zoho_mail": [
            f"https://mailadmin.zoho.com/{domain}",
            f"https://www.zoho.com/mail/{domain}",
        ],
        "proton_mail": [
            f"https://mail.proton.me/{domain}",
        ],
        "fastmail": [
            f"https://www.fastmail.com/account/{domain}",
        ],
        "mailgun": [
            f"https://app.mailgun.com/app/domains/{domain}",
        ],
        "sendgrid": [
            f"https://app.sendgrid.com/settings/sender_auth/domains/{domain}",
        ],
        "amazon_ses": [
            f"https://console.aws.amazon.com/ses/home?region=us-east-1#verified-senders-domain:{domain}",
        ],
        "mailchimp": [
            f"https://mandrillapp.com/settings/domains/{domain}",
        ],
        "postmark": [
            f"https://account.postmarkapp.com/servers/domain/{domain}",
        ],
    }

    paths = verification_paths.get(provider_id, [f"https://{domain}"])
    results = []

    for path in paths:
        try:
            r = await client.get(path)
            takeover_check = check_takeover_via_http(provider_id, domain, r.text, r.status_code)
            results.append({
                "url": path,
                "status": r.status_code,
                "takeover_check": takeover_check,
            })
            if takeover_check["vulnerable"]:
                break
        except Exception as e:
            results.append({"url": path, "error": str(e)})

    return {
        "verified": any(r.get("takeover_check", {}).get("vulnerable") for r in results),
        "provider": fp.name,
        "domain": domain,
        "checks": results,
    }


def get_provider_info(provider_id: str) -> EmailProviderFingerprint | None:
    """Get provider fingerprint by ID."""
    return EMAIL_PROVIDERS.get(provider_id)


def list_all_providers() -> list[dict[str, str]]:
    """List all known email providers."""
    return [{"id": k, "name": v.name} for k, v in EMAIL_PROVIDERS.items()]


from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from .domain_intel import DomainIntelEngine


class EmailIntelligenceEngine:
    """Email infrastructure intelligence collection and analysis."""
    
    def __init__(self, db: Database, program_id: int, cfg: dict | None = None,
                 dns=None, domain=None):
        self.db = db
        self.program_id = program_id
        self.cfg = cfg or {}
        self.dns = dns
        self.domain_engine = domain
        self.scope = ProgramScope.from_rules(db.list_scope_rules(program_id))
    
    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    dns=None, domain=None) -> EmailIntelligenceEngine:
        if domain is None:
            # Build the RDAP domain engine so registrar/country can be
            # persisted to domain_metadata; collect() reads it per domain.
            domain = DomainIntelEngine.for_program(db, program_id)
        return cls(db, program_id, cfg, dns, domain)
    
    def _guard(self, asset: str) -> str:
        asset = asset.strip().lower().rstrip(".")
        if self.scope.rules and not self.scope.is_in_scope(asset):
            raise ScopeError(f"out-of-scope asset target: {asset}")
        return asset
    
    def _resolve_mx(self, domain: str) -> list[dict]:
        """Resolve MX records using provided DNS or system resolver."""
        if self.dns:
            records = self.dns.resolve(domain, "MX")
            parsed = []
            for r in records:
                # Parse "10 mx.google.com." format
                parts = r.strip().split(" ", 1)
                if len(parts) == 2:
                    try:
                        pref = int(parts[0])
                        exchange = parts[1].rstrip(".")
                    except ValueError:
                        pref = 10
                        exchange = r.rstrip(".")
                else:
                    pref = 10
                    exchange = r.rstrip(".")
                parsed.append({"preference": pref, "exchange": exchange})
            return parsed
        
        import dns.resolver
        mx_records = []
        try:
            answers = dns.resolver.resolve(domain, "MX")
            for rdata in answers:
                mx_records.append({
                    "preference": rdata.preference,
                    "exchange": str(rdata.exchange).rstrip("."),
                })
        except Exception:
            pass
        return mx_records
    
    def _resolve_txt(self, domain: str) -> list[str]:
        """Resolve TXT records."""
        if self.dns:
            records = self.dns.resolve(domain, "TXT")
            return [r.strip('"') for r in records]
        
        import dns.resolver
        txt_records = []
        try:
            answers = dns.resolver.resolve(domain, "TXT")
            for rdata in answers:
                txt_records.append(str(rdata).strip('"'))
        except Exception:
            pass
        return txt_records
    
    def _resolve_cname(self, domain: str) -> list[str]:
        """Resolve CNAME records."""
        if self.dns:
            return self.dns.resolve(domain, "CNAME")
        
        import dns.resolver
        cname_records = []
        try:
            answers = dns.resolver.resolve(domain, "CNAME")
            for rdata in answers:
                cname_records.append(str(rdata.target).rstrip("."))
        except Exception:
            pass
        return cname_records
    
    def _detect_provider(self, mx_records: list[dict]) -> str:
        """Detect email provider from MX records."""
        mx_text = " ".join([r["exchange"].lower() for r in mx_records])
        
        for provider_id, fp in EMAIL_PROVIDERS.items():
            for pattern in fp.mx_patterns:
                if re.search(pattern, mx_text, re.IGNORECASE):
                    return provider_id
        return "unknown"
    
    def _analyze_spf(self, txt_records: list[str]) -> dict:
        """Analyze SPF record for security issues."""
        spf_record = None
        for txt in txt_records:
            if txt.startswith("v=spf1"):
                spf_record = txt
                break
        
        issues = []
        if not spf_record:
            issues.append("missing_spf")
        else:
            if "~all" in spf_record:
                issues.append("soft_fail")
            if "+all" in spf_record:
                issues.append("permissive_all")
            if "include:" not in spf_record and "ip4:" not in spf_record and "ip6:" not in spf_record:
                issues.append("no_mechanisms")
        
        return {"record": spf_record, "issues": issues}
    
    def _analyze_dmarc(self, domain: str) -> dict:
        """Analyze DMARC record."""
        dmarc_domain = f"_dmarc.{domain}"
        txt_records = self._resolve_txt(dmarc_domain)
        
        dmarc_record = None
        for txt in txt_records:
            if txt.startswith("v=DMARC1"):
                dmarc_record = txt
                break
        
        policy = "none"
        if dmarc_record:
            if "p=reject" in dmarc_record:
                policy = "reject"
            elif "p=quarantine" in dmarc_record:
                policy = "quarantine"
        
        return {"record": dmarc_record, "policy": policy}
    
    def _check_dkim(self, domain: str, selectors: list[str]) -> list[str]:
        """Check for DKIM records."""
        found = []
        for selector in selectors:
            dkim_domain = f"{selector}._domainkey.{domain}"
            try:
                txt_records = self._resolve_txt(dkim_domain)
                for txt in txt_records:
                    if txt.startswith("v=DKIM1"):
                        found.append(selector)
                        break
            except Exception:
                pass
        return found
    
    def _check_bimi(self, domain: str) -> dict:
        """Check for BIMI record."""
        bimi_domain = f"default._bimi.{domain}"
        txt_records = self._resolve_txt(bimi_domain)
        
        for txt in txt_records:
            if txt.startswith("v=BIMI1"):
                return {"record": txt, "present": True}
        return {"present": False}
    
    def _check_takeover(self, domain: str, provider_id: str) -> bool:
        """Check for subdomain takeover."""
        if provider_id == "unknown":
            return False
        
        fp = EMAIL_PROVIDERS.get(provider_id)
        if not fp:
            return False
        
        cname_records = self._resolve_cname(domain)
        for cname in cname_records:
            for pattern in fp.cname_patterns:
                if re.search(pattern, cname, re.IGNORECASE):
                    return True
        return False
    
    async def collect(self, domain: str) -> dict:
        """Collect email intelligence for a domain."""
        domain = self._guard(domain)
        
        # Collect MX records
        mx_records = self._resolve_mx(domain)
        mx_hosts = [r["exchange"] for r in mx_records]
        
        # Detect provider
        provider_id = self._detect_provider(mx_records)
        provider_info = EMAIL_PROVIDERS.get(provider_id)
        provider_name = provider_info.name if provider_info else "Unknown"
        
        # Collect TXT records for SPF/DKIM analysis
        txt_records = self._resolve_txt(domain)
        
        # Analyze SPF
        spf_result = self._analyze_spf(txt_records)
        
        # Analyze DMARC
        dmarc_result = self._analyze_dmarc(domain)
        
        # Check DKIM
        selectors = self.cfg.get("email_dkim_selectors", ["google", "default", "k1", "k2", "selector1", "selector2"])
        dkim_selectors = self._check_dkim(domain, selectors)
        
        # Check BIMI
        bimi_result = self._check_bimi(domain)
        
        # Check takeover
        takeover_vulnerable = self._check_takeover(domain, provider_id)
        
        # Also collect domain metadata via domain engine if available
        registrar = ""
        country = ""
        if self.domain_engine:
            try:
                await self.domain_engine.collect(domain)
                # Get the parsed data from domain engine
                metadata = self.domain_engine.latest(domain)
                if metadata:
                    registrar = metadata.get("registrar", "")
                    country = metadata.get("registrant_country", "") or metadata.get("country", "")
            except Exception:
                pass
        
        # Persist domain metadata
        if registrar or country:
            self.db.record_domain_metadata(
                program_id=self.program_id,
                domain=domain,
                registrar=registrar,
                country=country,
                source="rdap+dns",
            )
        
        # Persist whois history (deduplicate)
        if self.domain_engine:
            try:
                metadata = self.domain_engine.latest(domain)
                if metadata:
                    # Check if whois history already exists for this domain
                    existing = self.db.list_whois_history(self.program_id, domain, limit=1)
                    if not existing:
                        self.db.record_whois_history(
                            program_id=self.program_id,
                            domain=domain,
                            registrar=metadata.get("registrar", ""),
                            registrant_org=metadata.get("registrant_org", ""),
                            country=metadata.get("registrant_country", "") or metadata.get("country", ""),
                            nameservers=metadata.get("nameservers", []),
                            statuses=metadata.get("statuses", []),
                            events=metadata.get("events", []),
                            source="rdap",
                        )
            except Exception:
                pass
        
        # Count findings
        findings = 0
        if spf_result["issues"]:
            findings += 1
        if dmarc_result["policy"] == "none":
            findings += 1
        if not dkim_selectors:
            findings += 1
        if not bimi_result["present"]:
            findings += 1
        if takeover_vulnerable:
            findings += 1
        
        # Persist email infrastructure
        self.db.record_email_infrastructure(
            program_id=self.program_id,
            domain=domain,
            mx=mx_hosts,
            spf=spf_result["record"] or "",
            dmarc=dmarc_result["record"] or "",
            dkim=dkim_selectors,
            bimi=bimi_result.get("record", ""),
            provider=provider_name,
            policy=dmarc_result["policy"],
            source="dns",
            confidence=90,
        )
        
        # Persist mail security findings
        if "missing_spf" in spf_result["issues"] or "soft_fail" in spf_result["issues"] or "permissive_all" in spf_result["issues"]:
            self.db.record_mail_security_finding(
                program_id=self.program_id,
                domain=domain,
                check="weak_spf",
                severity="medium" if "permissive_all" in spf_result["issues"] else "low",
                score=60 if "permissive_all" in spf_result["issues"] else 40,
                evidence={"spf_record": spf_result["record"], "issues": spf_result["issues"]},
            )
        
        if dmarc_result["policy"] == "none":
            self.db.record_mail_security_finding(
                program_id=self.program_id,
                domain=domain,
                check="missing_dmarc",
                severity="medium",
                score=50,
                evidence={"dmarc_policy": "none"},
            )
        
        if not dkim_selectors:
            self.db.record_mail_security_finding(
                program_id=self.program_id,
                domain=domain,
                check="missing_dkim",
                severity="low",
                score=30,
                evidence={"checked_selectors": selectors},
            )
        
        if not bimi_result["present"]:
            self.db.record_mail_security_finding(
                program_id=self.program_id,
                domain=domain,
                check="missing_bimi",
                severity="info",
                score=10,
                evidence={},
            )
        
        if takeover_vulnerable:
            self.db.record_mail_security_finding(
                program_id=self.program_id,
                domain=domain,
                check="subdomain_takeover",
                severity="high",
                score=80,
                evidence={"provider": provider_name, "provider_id": provider_id},
            )
        
        # Get domain metadata from domain engine if available
        registrar = ""
        country = ""
        if self.domain_engine:
            try:
                # The domain engine might have collected this
                metadata = self.domain_engine.latest(domain)
                if metadata:
                    registrar = metadata.get("registrar", "")
                    country = metadata.get("country", "")
            except Exception:
                pass
        
        # Persist domain metadata
        if registrar or country:
            self.db.record_domain_metadata(
                program_id=self.program_id,
                domain=domain,
                registrar=registrar,
                country=country,
                source="rdap+dns",
            )
        
        # Persist whois history
        if self.domain_engine:
            try:
                # The domain engine might have whois data
                pass
            except Exception:
                pass
        
        return {
            "domain": domain,
            "provider": provider_name,
            "policy": dmarc_result["policy"],
            "spf": bool(spf_result["record"]),
            "dmarc": bool(dmarc_result["record"]),
            "findings": findings,
        }