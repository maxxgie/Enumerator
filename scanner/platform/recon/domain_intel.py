"""Domain registration intelligence from RDAP.

The collector performs no DNS or HTTP probing beyond the RDAP endpoint. It
stores source-attributed registration facts and keeps every observation as a
history row for later diffing.
"""

from __future__ import annotations

import asyncio
from typing import Any, cast
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx

from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError

RDAP_BASE = "https://rdap.org/domain/"


def _now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_domain(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _vcard(entity: dict) -> dict:
    values: dict[str, str] = {}
    for entry in (entity.get("vcardArray") or [None, []])[1]:
        if isinstance(entry, list) and len(entry) >= 4:
            values[entry[0]] = entry[3]
    return values


def _entity_text(entity: dict, key: str) -> str:
    return str(_vcard(entity).get(key, "") or "")


def parse_rdap(data: dict) -> dict:
    registrar = ""
    registrant_org = ""
    registrant_country = ""
    abuse_email = ""
    abuse_phone = ""
    for entity in data.get("entities", []) or []:
        roles = {str(r).lower() for r in entity.get("roles", []) or []}
        if "registrar" in roles and not registrar:
            registrar = _entity_text(entity, "fn")
        if "registrant" in roles:
            registrant_org = (_entity_text(entity, "org")
                              or _entity_text(entity, "fn"))
            address = _vcard(entity).get("adr", "")
            if isinstance(address, list) and address:
                registrant_country = str(address[-1] or "")
        if "abuse" in roles:
            abuse_email = _entity_text(entity, "email") or abuse_email
            abuse_phone = _entity_text(entity, "tel") or abuse_phone
    nameservers = []
    for ns in data.get("nameservers", []) or []:
        name = ns.get("ldhName") or ns.get("unicodeName") or ""
        if name:
            nameservers.append(str(name).lower().rstrip("."))
    events = [{"action": e.get("eventAction", ""),
               "date": e.get("eventDate", "")}
              for e in data.get("events", []) or []]
    return {
        "registrar": registrar,
        "registrant_org": registrant_org,
        "registrant_country": registrant_country,
        "abuse_email": abuse_email,
        "abuse_phone": abuse_phone,
        "nameservers": sorted(set(nameservers)),
        "statuses": [str(s) for s in data.get("status", []) or []],
        "events": events,
        "raw_data": data,
    }


@dataclass
class RDAPClient:
    transport: object | None = None
    timeout: float = 10.0
    base_url: str = RDAP_BASE

    def fetch(self, domain: str) -> tuple[int, dict | None]:
        with httpx.Client(base_url=self.base_url, timeout=self.timeout,
                          transport=cast(httpx.BaseTransport | None, self.transport),
                          follow_redirects=True) as client:
            response = client.get(domain)
            if response.status_code == 404:
                return 404, None
            response.raise_for_status()
            return response.status_code, response.json()


@dataclass
class DomainIntelEngine:
    db: Database
    program_id: int
    client: RDAPClient = field(default_factory=RDAPClient)
    scope: ProgramScope = field(default_factory=ProgramScope)

    @classmethod
    def for_program(cls, db: Database, program_id: int,
                    client: RDAPClient | None = None) -> DomainIntelEngine:
        rules = db.list_scope_rules(program_id)
        return cls(db=db, program_id=program_id,
                   client=client or RDAPClient(),
                   scope=ProgramScope.from_rules(rules))

    def _guard(self, domain: str) -> str:
        domain = normalize_domain(domain)
        if self.scope.rules and not self.scope.is_in_scope(domain):
            raise ScopeError(f"out-of-scope domain intelligence target: {domain}")
        return domain

    async def collect(self, domain: str) -> dict:
        domain = self._guard(domain)
        status, data = await asyncio.to_thread(self.client.fetch, domain)
        if status == 404 or not data:
            return {"domain": domain, "found": False, "source": "rdap",
                    "status": status}
        parsed = parse_rdap(data)
        self.db.record_whois(self.program_id, domain, parsed)
        self.db.record_intel(self.program_id, domain, "whois", "rdap", 90,
                             {"registrar": parsed["registrar"],
                              "nameservers": parsed["nameservers"],
                              "statuses": parsed["statuses"]})
        self.db.add_timeline(self.program_id, domain, "whois_collected",
                             source="rdap")
        return {"domain": domain, "found": True, "source": "rdap",
                "status": status, **parsed}

    def history(self, domain: str) -> list[dict]:
        return self.db.list_whois(self.program_id, normalize_domain(domain))

    def latest(self, domain: str) -> dict | None:
        return self.db.latest_whois(self.program_id, normalize_domain(domain))

    def diff(self, domain: str) -> dict:
        rows = list(reversed(self.history(domain)))
        if len(rows) < 2:
            return {"domain": normalize_domain(domain), "changes": [],
                    "observations": len(rows)}
        previous, latest = rows[-2], rows[-1]
        changes = []
        for key in ("registrar", "registrant_org", "registrant_country",
                    "abuse_email", "abuse_phone", "nameservers", "statuses"):
            if previous.get(key) != latest.get(key):
                changes.append({"field": key, "old": previous.get(key),
                                "new": latest.get(key)})
        return {"domain": normalize_domain(domain), "changes": changes,
                "observations": len(rows)}