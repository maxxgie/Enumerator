"""Email provider subdomain takeover detection."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import re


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
        mx_patterns=[r"aspmx\.l\.google\.com", r"alt\d+\.aspmx\.l\.google\.com"],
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
        matches = {"cname": [], "mx": [], "txt": []}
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