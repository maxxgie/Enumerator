"""Passive DNS dataset ingestion from commercial and public APIs."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any, cast

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope, ScopeError
from ..auth.authorization import enforce


@dataclass
class PassiveDNSConfig:
    """Configuration for passive DNS sources."""
    securitytrails_key: str | None = None
    censys_id: str | None = None
    censys_secret: str | None = None
    farsight_key: str | None = None
    dnsdb_key: str | None = None
    virustotal_key: str | None = None
    passivetotal_key: str | None = None
    passivetotal_user: str | None = None
    enabled_sources: list[str] | None = None
    disabled_sources: list[str] | None = None
    rate_limit: float = 10.0
    timeout: float = 30.0
    max_results_per_source: int = 5000


class PassiveDNSEngine:
    """Collect passive DNS data from multiple commercial and public sources."""

    # Source confidence weights
    CONFIDENCE = {
        "securitytrails": 0.95,
        "censys": 0.9,
        "farsight": 0.95,
        "dnsdb": 0.95,
        "virustotal": 0.85,
        "passivetotal": 0.9,
        "crt_sh": 0.8,
        "dnsdumpster": 0.7,
        "threatcrowd": 0.7,
    }

    def __init__(self, db: Database, program_id: int, cfg: PassiveDNSConfig | dict):
        self.db = db
        self.program_id = program_id
        self.scope = ProgramScope.from_rules(db.list_scope_rules(program_id))

        if isinstance(cfg, dict):
            self.cfg = PassiveDNSConfig(**cfg)
        else:
            self.cfg = cfg

        self._audit = AuditLog(db._path.replace(".db", "") + "/reports/audit.jsonl" if hasattr(db, "_path") else "reports/audit.jsonl")

    def _normalize(self, host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    def _in_scope(self, host: str) -> bool:
        host = self._normalize(host)
        return not self.scope.rules or self.scope.is_in_scope(host)

    def _enabled(self, kind: str) -> bool:
        disabled = set(self.cfg.disabled_sources or [])
        enabled = self.cfg.enabled_sources or []
        if kind in disabled:
            return False
        return not enabled or kind in enabled

    async def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=float(self.cfg.timeout),
            follow_redirects=True,
            headers={"User-Agent": "Enumerator/1.0 PassiveDNS"})

    # ==================== SecurityTrails ====================

    async def _securitytrails_subdomains(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query SecurityTrails for subdomains."""
        if not self.cfg.securitytrails_key or not self._enabled("securitytrails"):
            return {"names": set(), "raw": {}}

        headers = {"apikey": self.cfg.securitytrails_key}
        names: set[str] = set()
        raw: dict = {}

        # Subdomains endpoint
        r = await client.get(
            f"https://api.securitytrails.com/v1/domain/{root}/subdomains",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["subdomains"] = data
            for sub in data.get("subdomains", []):
                host = f"{sub}.{root}".lower()
                if host != root:
                    names.add(host)

        # DNS history endpoint (for additional records)
        r = await client.get(
            f"https://api.securitytrails.com/v1/history/{root}/dns/a",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["dns_history_a"] = data
            for record in data.get("records", []):
                for value in record.get("values", []):
                    host = value.get("ip", "").lower()
                    if host and self._in_scope(host):
                        names.add(host)

        return {"names": names, "raw": raw}

    # ==================== Censys ====================

    async def _censys_certificates(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query Censys for certificates matching the domain."""
        if not (self.cfg.censys_id and self.cfg.censys_secret) or not self._enabled("censys"):
            return {"names": set(), "raw": {}}

        import base64
        auth = base64.b64encode(f"{self.cfg.censys_id}:{self.cfg.censys_secret}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json"}
        names: set[str] = set()
        raw: dict = {}

        # Search for certificates with the domain in subject/alt names
        query = f"parsed.names: {root} OR parsed.extensions.subject_alt_name.dns_names: {root}"
        payload = {"query": query, "page": 1, "fields": ["parsed.names", "parsed.extensions.subject_alt_name.dns_names"]}

        r = await client.post(
            "https://search.censys.io/api/v2/hosts/search",
            headers=headers, json=payload)
        if r.status_code == 200:
            data = r.json()
            raw["certificates"] = data
            for hit in data.get("result", {}).get("hits", []):
                for name in hit.get("parsed", {}).get("names", []):
                    name = name.lower().lstrip("*.")
                    if name.endswith(root) and name != root:
                        names.add(name)
                for name in hit.get("parsed", {}).get("extensions", {}).get("subject_alt_name", {}).get("dns_names", []):
                    name = name.lower().lstrip("*.")
                    if name.endswith(root) and name != root:
                        names.add(name)

        return {"names": names, "raw": raw}

    async def _censys_hosts(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query Censys hosts for subdomains."""
        if not (self.cfg.censys_id and self.cfg.censys_secret) or not self._enabled("censys"):
            return {"names": set(), "raw": {}}

        import base64
        auth = base64.b64encode(f"{self.cfg.censys_id}:{self.cfg.censys_secret}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}", "Content-Type": "application/json"}
        names: set[str] = set()
        raw: dict = {}

        query = f"services.tls.certificates.leaf_data.subject_dn: {root} OR services.tls.certificates.leaf_data.extensions.subject_alt_name.dns_names: {root}"
        payload = {"query": query, "page": 1, "fields": ["ip", "services"]}

        r = await client.post(
            "https://search.censys.io/api/v2/hosts/search",
            headers=headers, json=payload)
        if r.status_code == 200:
            data = r.json()
            raw["hosts"] = data
            for hit in data.get("result", {}).get("hits", []):
                for service in hit.get("services", []):
                    for name in service.get("tls", {}).get("certificates", {}).get("leaf_data", {}).get("extensions", {}).get("subject_alt_name", {}).get("dns_names", []):
                        name = name.lower().lstrip("*.")
                        if name.endswith(root) and name != root:
                            names.add(name)

        return {"names": names, "raw": raw}

    # ==================== Farsight DNSDB ====================

    async def _farsight_dnsdb(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query Farsight DNSDB for passive DNS records."""
        if not (self.cfg.farsight_key or self.cfg.dnsdb_key) or not self._enabled("farsight"):
            return {"names": set(), "raw": {}}

        api_key = self.cfg.farsight_key or self.cfg.dnsdb_key
        headers = cast(dict[str, str], {"Accept": "application/json", "X-API-Key": api_key})
        names: set[str] = set()
        raw: dict = {}

        # RRset query for subdomains
        r = await client.get(
            f"https://api.dnsdb.info/dnsdb/v2/rrset/name/*.{root}",
            headers=headers)
        if r.status_code == 200:
            raw["rrsets"] = r.json()
            for entry in r.json().get("data", []):
                for rr in entry.get("rr", []):
                    name = rr.get("name", "").lower().rstrip(".")
                    if name.endswith(root) and name != root:
                        names.add(name)

        # Rdata query for IP-to-domain mapping
        r = await client.get(
            f"https://api.dnsdb.info/dnsdb/v2/rdata/name/{root}",
            headers=headers)
        if r.status_code == 200:
            raw["rdata"] = r.json()
            for entry in r.json().get("data", []):
                name = entry.get("rrname", "").lower().rstrip(".")
                if name.endswith(root) and name != root:
                    names.add(name)

        return {"names": names, "raw": raw}

    # ==================== VirusTotal ====================

    async def _virustotal_passive_dns(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query VirusTotal for passive DNS records."""
        if not self.cfg.virustotal_key or not self._enabled("virustotal"):
            return {"names": set(), "raw": {}}

        headers = {"x-apikey": self.cfg.virustotal_key}
        names: set[str] = set()
        raw: dict = {}

        # Subdomains endpoint
        r = await client.get(
            f"https://www.virustotal.com/api/v3/domains/{root}/subdomains?limit={self.cfg.max_results_per_source}",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["subdomains"] = data
            for item in data.get("data", []):
                host = item.get("id", "").lower()
                if host.endswith(root) and host != root:
                    names.add(host)

        # Passive DNS resolutions
        r = await client.get(
            f"https://www.virustotal.com/api/v3/domains/{root}/resolutions?limit={self.cfg.max_results_per_source}",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["resolutions"] = data
            for item in data.get("data", []):
                host = item.get("attributes", {}).get("hostname", "").lower()
                if host.endswith(root) and host != root:
                    names.add(host)

        return {"names": names, "raw": raw}

    # ==================== PassiveTotal (RiskIQ) ====================

    async def _passivetotal_passive_dns(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query PassiveTotal for passive DNS records."""
        if not (self.cfg.passivetotal_key and self.cfg.passivetotal_user) or not self._enabled("passivetotal"):
            return {"names": set(), "raw": {}}

        import base64
        auth = base64.b64encode(f"{self.cfg.passivetotal_user}:{self.cfg.passivetotal_key}".encode()).decode()
        headers = {"Authorization": f"Basic {auth}"}
        names: set[str] = set()
        raw: dict = {}

        # Passive DNS endpoint
        r = await client.get(
            f"https://api.passivetotal.org/v2/dns/passive?query={root}",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["passive_dns"] = data
            for entry in data.get("results", []):
                host = entry.get("resolve", "").lower()
                if host.endswith(root) and host != root:
                    names.add(host)

        # SSL certificates
        r = await client.get(
            f"https://api.passivetotal.org/v2/ssl-certificate/history?query={root}",
            headers=headers)
        if r.status_code == 200:
            data = r.json()
            raw["ssl_history"] = data
            for entry in data.get("results", []):
                for name in entry.get("subjectAltName", []):
                    name = name.lower().lstrip("*.")
                    if name.endswith(root) and name != root:
                        names.add(name)

        return {"names": names, "raw": raw}

    # ==================== Public Sources (no API key) ====================

    async def _crt_sh(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query crt.sh for certificate transparency logs."""
        if not self._enabled("crt_sh"):
            return {"names": set(), "raw": {}}

        names: set[str] = set()
        raw: dict = {}

        r = await client.get(f"https://crt.sh/?q=%25.{root}&output=json")
        if r.status_code == 200:
            raw["crt_sh"] = r.json()
            for entry in r.json():
                for line in (entry.get("name_value") or "").splitlines():
                    host = line.strip().lstrip("*.").lower()
                    if host.endswith(root) and host != root:
                        names.add(host)

        return {"names": names, "raw": raw}

    async def _threatcrowd(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query ThreatCrowd for subdomains."""
        if not self._enabled("threatcrowd"):
            return {"names": set(), "raw": {}}

        names: set[str] = set()
        raw: dict = {}

        r = await client.get(f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={root}")
        if r.status_code == 200:
            raw["threatcrowd"] = r.json()
            for sub in r.json().get("subdomains", []):
                host = sub.lower()
                if host.endswith(root) and host != root:
                    names.add(host)

        return {"names": names, "raw": raw}

    async def _dnsdumpster(self, client: httpx.AsyncClient, root: str) -> dict[str, Any]:
        """Query DNSDumpster for subdomains (requires CSRF handling)."""
        if not self._enabled("dnsdumpster"):
            return {"names": set(), "raw": {}}

        names: set[str] = set()
        raw: dict = {}

        try:
            # Get CSRF token
            r = await client.get("https://dnsdumpster.com/")
            if r.status_code == 200:
                csrf_match = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', r.text)
                if csrf_match:
                    csrf = csrf_match.group(1)
                    r = await client.post(
                        "https://dnsdumpster.com/",
                        data={"csrfmiddlewaretoken": csrf, "targetip": root},
                        headers={"Referer": "https://dnsdumpster.com/", "Origin": "https://dnsdumpster.com/"})
                    if r.status_code == 200:
                        raw["dnsdumpster"] = r.text
                        # Parse results table
                        host_re = re.compile(r'([a-z0-9][a-z0-9._-]+\.' + re.escape(root) + r')', re.IGNORECASE)
                        for match in host_re.findall(r.text):
                            host = match.lower().rstrip(".")
                            if host != root:
                                names.add(host)
        except Exception:
            pass

        return {"names": names, "raw": raw}

    # ==================== Core Collection Logic ====================

    async def _record_source(self, kind: str, query: str,
                             names: set[str], raw: dict | None = None) -> int:
        """Record passive DNS source and results."""
        source_id = self.db.create_recon_source(self.program_id, kind, query)
        count = 0
        confidence = self.CONFIDENCE.get(kind, 0.5)

        for host in sorted(names):
            host = self._normalize(host)
            if not host or not valid_hostname(host) or not self._in_scope(host):
                continue
            asset_id = self.db.upsert_target(self.program_id, host, "subdomain")
            self.db.record_recon_result(source_id, host, confidence,
                                        raw or {"kind": kind}, asset_id)
            self.db.record_intel(self.program_id, host, "recon", kind,
                                 int(confidence * 100), raw or {})
            count += 1

        self.db.finish_recon_source(source_id, "completed", count)
        self._audit.write("passive_dns_source", kind=kind, query=query,
                          found=count, confidence=confidence)
        return source_id

    async def collect(self, root: str, sources: list[str] | None = None) -> dict:
        """Collect passive DNS data for a root domain."""
        root = self._normalize(root)
        if self.scope.rules and not self.scope.is_in_scope(root):
            raise ScopeError(f"out-of-scope passive DNS target: {root}")

        enforce(root, self.db.get_config() if hasattr(self.db, "get_config") else {}, "scan")

        async with await self._client() as client:
            # Map of source name to collector method
            collectors = {
                "securitytrails": self._securitytrails_subdomains,
                "censys": self._censys_certificates,  # Also try hosts
                "farsight": self._farsight_dnsdb,
                "virustotal": self._virustotal_passive_dns,
                "passivetotal": self._passivetotal_passive_dns,
                "crt_sh": self._crt_sh,
                "threatcrowd": self._threatcrowd,
                "dnsdumpster": self._dnsdumpster,
            }

            # Determine which sources to run
            available_sources = list(collectors.keys())
            if sources:
                selected = [s for s in sources if s in available_sources]
            else:
                selected = [s for s in available_sources if self._enabled(s)]

            if not selected:
                return {"root": root, "sources": [], "total": 0, "error": "no sources enabled"}

            # Run collectors with semaphore for rate limiting
            sem = asyncio.Semaphore(max(1, int(self.cfg.rate_limit)))

            async def run_collector(name: str, method):
                async with sem:
                    try:
                        return await method(client, root)
                    except Exception as e:
                        return {"names": set(), "raw": {"error": str(e)}}

            results = await asyncio.gather(
                *[run_collector(name, collectors[name]) for name in selected],
                return_exceptions=True)

            source_manifest = []
            all_names: set[str] = set()

            for name, result in zip(selected, results, strict=False):
                if isinstance(result, Exception):
                    source_manifest.append({"kind": name, "error": str(result), "count": 0})
                    continue

                r = cast(dict[str, Any], result)
                names = {h for h in r["names"] if self._in_scope(h)}
                all_names.update(names)

                source_id = await self._record_source(name, root, names, r["raw"])
                source_manifest.append({"kind": name, "source_id": source_id, "count": len(names)})

            return {
                "root": root,
                "sources": source_manifest,
                "total": len(all_names),
                "names": sorted(all_names)
            }


async def run_passive_dns(
    database: Database,
    program_id: int,
    root: str,
    config: PassiveDNSConfig | dict | None = None,
    sources: list[str] | None = None
) -> dict:
    """Run passive DNS collection and persist results."""
    if config is None:
        # Load from database config
        db_config = database.get_config() if hasattr(database, "get_config") else {}
        config = PassiveDNSConfig(
            securitytrails_key=db_config.get("securitytrails_key"),
            censys_id=db_config.get("censys_id"),
            censys_secret=db_config.get("censys_secret"),
            farsight_key=db_config.get("farsight_key"),
            dnsdb_key=db_config.get("dnsdb_key"),
            virustotal_key=db_config.get("virustotal_key"),
            passivetotal_key=db_config.get("passivetotal_key"),
            passivetotal_user=db_config.get("passivetotal_user"),
            enabled_sources=db_config.get("passive_dns_enabled_sources"),
            disabled_sources=db_config.get("passive_dns_disabled_sources"),
            rate_limit=db_config.get("passive_dns_rate_limit", 10.0),
            timeout=db_config.get("passive_dns_timeout", 30.0),
        )

    engine = PassiveDNSEngine(database, program_id, config)
    return await engine.collect(root, sources)