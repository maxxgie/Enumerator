"""Email and domain metadata intelligence.

The collector correlates registration facts, mail routing, SPF/DKIM/DMARC/BIMI
posture, and hosting metadata. DNS collection is delegated to the existing
multi-resolver engine; registration facts are delegated to the RDAP engine.
Every observation is source-attributed and persisted for history and risk use.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..infra import classify_ip
from ..recon import DNSEngine, DomainIntelEngine, normalize_domain

DEFAULT_DKIM_SELECTORS = ["google", "selector1", "selector2", "facebook", "default"]
PROVIDER_MARKERS = (
    ("google", "Google Workspace"),
    ("googlemail", "Google Workspace"),
    ("outlook", "Microsoft 365"),
    ("protection.outlook", "Microsoft 365"),
    ("mimecast", "Mimecast"),
    ("proofpoint", "Proofpoint"),
    ("pphosted", "Proofpoint"),
    ("zoho", "Zoho Mail"),
    ("amazonaws", "Amazon WorkMail"),
    ("mailgun", "Mailgun"),
    ("sendgrid", "SendGrid"),
    ("icloud", "Apple iCloud"),
    ("yandex", "Yandex Mail"),
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _clean_txt(values: list[str]) -> list[str]:
    return [str(v or "").strip().strip('"') for v in values if str(v or "").strip()]


def _mx_host(value: str) -> str:
    parts = str(value or "").split()
    host = parts[-1] if parts else ""
    return host.strip().strip('"').rstrip(".").lower()


def _provider(mx_hosts: list[str]) -> str:
    joined = " ".join(mx_hosts).lower()
    for marker, name in PROVIDER_MARKERS:
        if marker in joined:
            return name
    return "self-hosted" if mx_hosts else ""


def _dmarc_policy(dmarc: str) -> str:
    match = re.search(r"(?:^|;\s*)p=([a-z]+)", dmarc or "", re.IGNORECASE)
    return match.group(1).lower() if match else ""


@dataclass
class EmailIntelligenceEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    dns: Any | None = None
    domain: Any | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    dns: Any | None = None,
                    domain: Any | None = None) -> EmailIntelligenceEngine:
        rules = db.list_scope_rules(program_id)
        return cls(
            db=db, program_id=program_id, cfg=cfg or {},
            scope=ProgramScope.from_rules(rules),
            dns=dns or DNSEngine(db, program_id,
                                 timeout=float((cfg or {}).get("dns_timeout", 5.0))),
            domain=domain or DomainIntelEngine.for_program(db, program_id))

    def _guard(self, domain: str) -> str:
        domain = normalize_domain(domain)
        if self.scope.rules and not self.scope.is_in_scope(domain):
            raise ScopeError(f"out-of-scope email intelligence target: {domain}")
        return domain

    def _resolve(self, host: str, rtype: str) -> list[str]:
        if self.dns is None:
            return []
        return list(self.dns.resolve(host, rtype) or [])

    def _whois_history_if_changed(self, domain: str, previous: dict | None,
                                  whois: dict) -> None:
        if not whois.get("found"):
            return
        current = {
            "registrar": whois.get("registrar", ""),
            "registrant_org": whois.get("registrant_org", ""),
            "country": whois.get("registrant_country", ""),
            "nameservers": whois.get("nameservers", []),
            "statuses": whois.get("statuses", []),
        }
        normalized_previous = dict(previous or {})
        if normalized_previous:
            normalized_previous["country"] = normalized_previous.get(
                "registrant_country", "")
        if previous is None or any(normalized_previous.get(k) != v
                                   for k, v in current.items()):
            self.db.record_whois_history(
                self.program_id, domain,
                registrar=current["registrar"],
                registrant_org=current["registrant_org"],
                country=current["country"],
                nameservers=current["nameservers"],
                statuses=current["statuses"],
                events=whois.get("events", []),
                source=whois.get("source", "rdap"))

    async def collect(self, domain: str) -> dict:
        domain = self._guard(domain)
        if not self.cfg.get("email_enabled", True):
            return {"domain": domain, "skipped": True,
                    "reason": "email collection disabled"}
        previous = self.db.latest_whois(self.program_id, domain)
        whois = await self.domain.collect(domain)
        self._whois_history_if_changed(domain, previous, whois)

        mx = sorted({host for host in (
            _mx_host(v) for v in await asyncio.to_thread(
                self._resolve, domain, "MX")) if host})
        selectors = list(self.cfg.get("email_dkim_selectors") or DEFAULT_DKIM_SELECTORS)
        lookups = [
            asyncio.to_thread(self._resolve, domain, "TXT"),
            asyncio.to_thread(self._resolve, f"_dmarc.{domain}", "TXT"),
            asyncio.to_thread(self._resolve, f"default._bimi.{domain}", "TXT"),
        ]
        lookups.extend(
            asyncio.to_thread(
                self._resolve, f"{selector}._domainkey.{domain}", "TXT")
            for selector in selectors)
        resolved = await asyncio.gather(*lookups)
        txt = _clean_txt(resolved[0])
        spf = next((v for v in txt if "v=spf1" in v.lower()), "")
        dmarc = next((v for v in _clean_txt(resolved[1])
                      if "v=dmarc1" in v.lower()), "")
        bimi = next((v for v in _clean_txt(resolved[2])
                     if "v=bimi1" in v.lower()), "")
        dkim: list[str] = []
        for selector, values in zip(selectors, resolved[3:], strict=False):
            dkim.extend(f"{selector}:{value}"
                        for value in _clean_txt(values))
        provider = _provider(mx)
        policy = _dmarc_policy(dmarc)

        self.db.record_email_infrastructure(
            self.program_id, domain, mx=mx, spf=spf, dmarc=dmarc,
            dkim=dkim, bimi=bimi, provider=provider, policy=policy,
            source="dns", confidence=85)
        findings = self._mail_findings(domain, mx, spf, dmarc, policy, dkim, bimi)
        for check, severity, score, evidence in findings:
            self.db.record_mail_security_finding(
                self.program_id, domain, check, severity, score, evidence)

        ips = (await asyncio.to_thread(self._resolve, domain, "A")
               + await asyncio.to_thread(self._resolve, domain, "AAAA"))
        info = classify_ip(ips[0]) if ips else {}
        metadata = {
            "mx": mx, "spf": spf, "dmarc": dmarc, "dkim": dkim,
            "bimi": bimi, "provider": provider, "policy": policy,
            "ips": sorted(set(ips)),
        }
        self.db.record_domain_metadata(
            self.program_id, domain,
            registrar=whois.get("registrar", ""),
            registrant_org=whois.get("registrant_org", ""),
            country=whois.get("registrant_country", ""),
            asn=info.get("asn", ""), org=info.get("org", ""),
            cloud=info.get("cloud", ""), cdn=info.get("cdn", ""),
            metadata=metadata, source="rdap+dns", confidence=85)
        self.db.record_intel(self.program_id, domain, "email", "dns", 85,
                             {"mx": mx, "provider": provider,
                              "spf": bool(spf), "dmarc": bool(dmarc),
                              "dkim": len(dkim), "bimi": bool(bimi)})
        self.db.record_intel(self.program_id, domain, "domain_metadata",
                             "rdap+dns", 85,
                             {"registrar": whois.get("registrar", ""),
                              "country": whois.get("registrant_country", ""),
                              "asn": info.get("asn", ""),
                              "cloud": info.get("cloud", "")})
        if provider:
            self.db.relate(self.program_id, "domain", domain, "provider",
                           provider, "uses_mail_provider", 70)
        self.db.add_timeline(self.program_id, domain, "email_collected",
                             source="dns")
        return {"domain": domain, "mx": mx, "provider": provider,
                "spf": bool(spf), "dmarc": bool(dmarc), "policy": policy,
                "dkim": len(dkim), "bimi": bool(bimi),
                "findings": len(findings)}

    def _mail_findings(self, domain: str, mx: list[str], spf: str, dmarc: str,
                       policy: str, dkim: list[str], bimi: str
                       ) -> list[tuple[str, str, int, dict]]:
        findings: list[tuple[str, str, int, dict]] = []
        if not spf:
            findings.append(("missing_spf", "medium", 35,
                             {"domain": domain, "mx": mx}))
        elif not spf.lower().rstrip().endswith("-all"):
            findings.append(("weak_spf", "medium", 20,
                             {"domain": domain, "spf": spf}))
        if not dmarc:
            findings.append(("missing_dmarc", "high", 45,
                             {"domain": domain, "mx": mx}))
        elif policy == "none":
            findings.append(("dmarc_policy_none", "medium", 25,
                             {"domain": domain, "dmarc": dmarc}))
        if not dkim:
            findings.append(("missing_dkim", "low", 10,
                             {"domain": domain, "selectors": []}))
        if not bimi:
            findings.append(("missing_bimi", "low", 5,
                             {"domain": domain}))
        return findings

    async def collect_queued(self, domain: str) -> dict:
        from ..platform import AsyncWorker, DBQueue
        domain = self._guard(domain)
        queue_name = f"email:{self.program_id}"
        queue = DBQueue(self.db, queue_name)
        queue.add(domain)

        async def runner(root: str | None) -> dict:
            return await self.collect(root or domain)

        worker = AsyncWorker(self.db, runner, f"email-{self.program_id}",
                             queue=queue_name, poll_interval=0.1)
        await worker.run_forever(max_idle=1)
        return {"domain": domain, "queued": 1, "processed": worker.processed,
                "failed": worker.failed, "queue": queue_name}

    def history(self, domain: str) -> list[dict]:
        return self.db.list_whois_history(self.program_id, normalize_domain(domain))

    def findings(self, domain: str | None = None) -> list[dict]:
        return self.db.list_mail_security_findings(
            self.program_id, normalize_domain(domain) if domain else None)

    def infrastructure(self, domain: str | None = None) -> list[dict]:
        return self.db.list_email_infrastructure(
            self.program_id, normalize_domain(domain) if domain else None)

    def metadata(self, domain: str | None = None) -> list[dict]:
        return self.db.list_domain_metadata(
            self.program_id, normalize_domain(domain) if domain else None)