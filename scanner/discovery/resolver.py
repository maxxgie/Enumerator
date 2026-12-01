"""DNS/CNAME resolution with wildcard detection, chain following, caching, retry budget, history, propagation."""

from __future__ import annotations

import asyncio
import json
import random
import string
import time
from datetime import datetime, timezone
from pathlib import Path

import dns.asyncresolver
import dns.query
import dns.resolver
import dns.zone

from ..platform.security import EgressGuard

PUBLIC_RESOLVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]


class Resolver:
    def __init__(self, cfg: dict):
        settings = cfg.get("settings", {})
        self.concurrency = int(settings.get("concurrency", 50))
        self.timeout = float(settings.get("dns_timeout", 5.0))
        self.retries = int(settings.get("dns_retries", 2))
        self.max_retries_per_host = int(settings.get("max_retries_per_host", 3))
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.timeout = self.timeout
        self._resolver.lifetime = self.timeout
        self._wildcard = False
        self._cache: dict[tuple[str, str], tuple[float, list[str]]] = {}
        self.cache_ttl = float(settings.get("dns_cache_ttl", 300.0))
        self.max_cache_entries = int(settings.get("dns_cache_max_entries", 10000))
        self.failures: list[str] = []
        self.history_dir = Path(settings.get("report_dir", "reports")) / "dns_history"
        self.history_dir.mkdir(parents=True, exist_ok=True)
        self.egress = EgressGuard(
            enabled=bool(settings.get("egress_guard", False)),
            allow_private=bool(settings.get("allow_private", False)))

    def _cache_get(self, key: tuple[str, str]) -> list[str] | None:
        entry = self._cache.get(key)
        if entry is None:
            return None
        ts, value = entry
        if self.cache_ttl > 0 and (time.monotonic() - ts) > self.cache_ttl:
            self._cache.pop(key, None)
            return None
        return value

    def _cache_set(self, key: tuple[str, str], value: list[str]) -> None:
        if len(self._cache) >= self.max_cache_entries and key not in self._cache:
            # evict oldest entries to bound memory
            for old in sorted(self._cache, key=lambda k: self._cache[k][0])[
                    :max(1, self.max_cache_entries // 10)]:
                self._cache.pop(old, None)
        self._cache[key] = (time.monotonic(), value)

    async def _query(self, host: str, rdtype: str) -> list[str]:
        key = (host, rdtype)
        cached = self._cache_get(key)
        if cached is not None:
            return cached
        for attempt in range(self.retries + 1):
            try:
                ans = await self._resolver.resolve(host, rdtype)
                if rdtype in ("CNAME", "PTR", "DNAME", "NS", "SRV"):
                    out = [r.target.to_text().rstrip(".") for r in ans]
                else:
                    out = [r.to_text() for r in ans]
                self._cache_set(key, out)
                return out
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                self._cache_set(key, [])
                return []
            except Exception:  # noqa: BLE001
                await asyncio.sleep(0.5 * (2 ** attempt))
        self._cache_set(key, [])
        return []

    def _history_path(self, host: str) -> Path:
        return self.history_dir / (host.replace(".", "_") + ".json")

    def load_history(self, host: str) -> dict:
        p = self._history_path(host)
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                return {}
        return {}

    def save_history(self, host: str, record: dict) -> None:
        hist = self.load_history(host)
        hist.setdefault("seen", []).append({
            "ts": datetime.now(timezone.utc).isoformat(),
            "a": record.get("a_records", []),
            "cname": record.get("cname_chain", []),
        })
        self._history_path(host).write_text(json.dumps(hist, indent=2), encoding="utf-8")

    async def check_propagation(self, host: str) -> dict:
        """Query A record across public resolvers to detect propagation inconsistency."""
        results: dict[str, list[str]] = {}
        for res_ip in PUBLIC_RESOLVERS:
            r = dns.asyncresolver.Resolver()
            r.nameservers = [res_ip]
            r.timeout = self.timeout
            r.lifetime = self.timeout
            try:
                ans = await r.resolve(host, "A")
                results[res_ip] = sorted(a.to_text() for a in ans)
            except Exception:  # noqa: BLE001
                results[res_ip] = []
        unique = {tuple(v) for v in results.values()}
        return {"resolvers": results, "consistent": len(unique) <= 1}

    async def detect_wildcard(self, root: str) -> bool:
        probe = "".join(random.choices(string.ascii_lowercase, k=12)) + "." + root
        records = await self._query(probe, "A")
        self._wildcard = bool(records)
        return self._wildcard

    async def resolves(self, host: str) -> bool:
        ok = bool(await self._query(host, "A"))
        if not ok:
            self.failures.append(host)
        return ok

    async def cname_chain(self, host: str) -> list[str]:
        chain: list[str] = []
        seen: set[str] = set()
        current = host
        for _ in range(10):
            if current in seen:
                break
            seen.add(current)
            cnames = await self._query(current, "CNAME")
            if not cnames:
                break
            target = cnames[0]
            chain.append(target)
            current = target
        return chain

    async def resolve_record(self, host: str) -> dict:
        if self.egress.enabled:
            guard = self.egress.check(host)
            if not guard["ok"]:
                return {"host": host, "a_records": [], "aaaa_records": [],
                        "cname_chain": [], "final_target": None,
                        "wildcard": self._wildcard, "blocked": True,
                        "block_reason": "egress_guard"}
        a = await self._query(host, "A")
        aaaa = await self._query(host, "AAAA")
        chain = await self.cname_chain(host)
        record = {
            "host": host,
            "a_records": a,
            "aaaa_records": aaaa,
            "cname_chain": chain,
            "final_target": chain[-1] if chain else None,
            "wildcard": self._wildcard,
        }
        for rtype in ("MX", "NS", "TXT", "SOA", "CAA", "PTR", "DNAME", "SRV"):
            record[f"{rtype.lower()}_records"] = await self._query(host, rtype)
        record["spf_records"] = [t for t in record["txt_records"]
                                 if "v=spf1" in t.lower()]
        record["dmarc_records"] = await self._query(f"_dmarc.{host}", "TXT")
        record["dnssec"] = await self._dnssec(host)
        record["dangling"] = bool(chain) and not a and not aaaa
        return record

    async def zone_transfer(self, root: str) -> list[str]:
        """Best-effort AXFR/IXFR against the root's nameservers (often refused)."""
        names: list[str] = []
        for ns in await self._query(root, "NS"):
            try:
                z = await asyncio.to_thread(
                    dns.zone.from_xfr,
                    dns.query.xfr(ns, root, timeout=self.timeout))
                names.extend(n.to_text().rstrip(".") for n in z.nodes
                             if n != "@" and n.endswith(root))
            except Exception:  # noqa: BLE001
                continue
        return sorted(set(names))

    async def nsec_walk(self, root: str, max_names: int = 200) -> list[str]:
        """Best-effort NSEC walk (requires NSEC-signed zone; usually blocked)."""
        found: list[str] = []
        current = root
        for _ in range(max_names):
            try:
                ans = await self._resolver.resolve(current, "NSEC",
                                                   raise_on_no_answer=False)
                rdatas = list(ans)
            except Exception:  # noqa: BLE001
                break
            if not rdatas:
                break
            nxt = getattr(rdatas[0], "next", None)
            if not nxt:
                break
            nxt = nxt.to_text().rstrip(".") if hasattr(nxt, "to_text") else str(nxt)
            if not nxt.endswith(root) or nxt in found or nxt == root:
                break
            found.append(nxt)
            current = nxt
        return found

    async def consensus(self, host: str) -> dict:
        """Alias of check_propagation with a stable shape for callers."""
        return await self.check_propagation(host)

    async def _dnssec(self, host: str) -> bool:
        try:
            ans = await self._resolver.resolve(host, "A", raise_on_no_answer=False)
            return bool(getattr(ans.response, "flags", 0) & 0x0020)  # AD flag
        except Exception:  # noqa: BLE001
            return False