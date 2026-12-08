"""DNS intelligence engine: multi-resolver collection, cache, history, diff."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import dns.exception
import dns.resolver

from ...core.db import Database

DEFAULT_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
DKIM_SELECTORS = ["google", "selector1", "selector2", "facebook", "default"]


def _now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class DNSRecord:
    host: str
    owner: str
    rtype: str
    value: str
    ttl: int = 0
    source: str = "resolver"


class DNSEngine:
    def __init__(self, db: Database, program_id: int,
                 resolvers: list[str] | None = None, timeout: float = 5.0,
                 cache_ttl: int = 300):
        self.db = db
        self.program_id = program_id
        self.resolvers = resolvers or DEFAULT_RESOLVERS
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self._cache: dict[tuple[str, str], tuple[list[str], float]] = {}

    def _query(self, host: str, rtype: str, resolver: str) -> list[str]:
        q = dns.resolver.Resolver(configure=False)
        q.nameservers = [resolver]
        q.timeout = self.timeout
        q.lifetime = self.timeout
        try:
            ans = q.resolve(host, rtype)
            return [r.to_text() for r in ans]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                dns.resolver.NoNameservers, dns.exception.Timeout):
            return []

    def resolve(self, host: str, rtype: str) -> list[str]:
        key = (host, rtype)
        cached = self._cache.get(key)
        if cached and time.time() - cached[1] < self.cache_ttl:
            return cached[0]
        # Persistent DB cache: reuse previously resolved values before hitting
        # the network again.
        persisted = self.db.cached_dns(host, rtype)
        if persisted:
            self._cache[key] = (persisted, time.time())
            return persisted
        for resolver in self.resolvers:
            values = self._query(host, rtype, resolver)
            if values:
                self._cache[key] = (values, time.time())
                for v in values:
                    self.db.cache_dns(host, rtype, v, 0, resolver)
                return values
        self._cache[key] = ([], time.time())
        return []

    async def collect(self, host: str, include_dkim: bool = True) -> dict:
        host = host.lower().rstrip(".")
        types = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA"]
        records: list[DNSRecord] = []
        for rtype in types:
            for value in await asyncio.to_thread(self.resolve, host, rtype):
                records.append(DNSRecord(host, host, rtype, value))
        spf = [r.value for r in records if r.rtype == "TXT" and "v=spf1" in r.value.lower()]
        dmarc_owner = f"_dmarc.{host}"
        dmarc = await asyncio.to_thread(self.resolve, dmarc_owner, "TXT")
        if include_dkim:
            for sel in DKIM_SELECTORS:
                dkim_owner = f"{sel}._domainkey.{host}"
                dkim = await asyncio.to_thread(
                    self.resolve, dkim_owner, "TXT")
                for value in dkim:
                    records.append(DNSRecord(host, dkim_owner, "DKIM",
                                             f"{sel}:{value}"))
        for value in dmarc:
            records.append(DNSRecord(host, dmarc_owner, "DMARC", value))
        for value in spf:
            records.append(DNSRecord(host, host, "SPF", value))
        self.save(host, records)
        return {"host": host, "count": len(records),
                "types": sorted({r.rtype for r in records})}

    def save(self, host: str, records: list[DNSRecord]) -> None:
        import uuid
        batch = f"batch_{uuid.uuid4().hex}"
        for r in records:
            self.db.record_dns(host, r.rtype, r.owner, r.value, r.ttl,
                               r.source, batch)
        self.db.record_intel(self.program_id, host, "dns", "dns_engine", 90,
                             {"count": len(records)})
        self.db.add_timeline(self.program_id, host, "dns_collected",
                             source="dns_engine")

    def history(self, host: str) -> list[dict]:
        return self.db.list_dns(host)

    def diff(self, host: str) -> dict:
        rows = self.history(host)
        batches: list[dict[str, set[str]]] = []
        index: dict[str, dict[str, set[str]]] = {}
        for r in reversed(rows):
            key = r.get("batch") or r["observed_at"]
            if key not in index:
                index[key] = {}
                batches.append(index[key])
            index[key].setdefault(r["record_type"], set()).add(r["value"])
        if len(batches) < 2:
            return {"host": host, "changes": [], "batches": len(batches)}
        previous, latest = batches[-2], batches[-1]
        changes = []
        for rtype in sorted(set(previous) | set(latest)):
            added = latest.get(rtype, set()) - previous.get(rtype, set())
            removed = previous.get(rtype, set()) - latest.get(rtype, set())
            if added or removed:
                changes.append({"type": rtype, "added": sorted(added),
                                "removed": sorted(removed)})
        return {"host": host, "changes": changes, "batches": len(batches)}