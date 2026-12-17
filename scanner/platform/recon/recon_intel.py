from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import ssl
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import httpx

from ...core.audit import AuditLog
from ...core.db import Database
from ...core.hostname import valid_hostname
from ...core.scope import ProgramScope, ScopeError
from ...discovery.discovery import DEFAULT_WORDLIST, permutations
from ...discovery.resolver import Resolver
from ...version import USER_AGENT
from ..auth.authorization import enforce
from ..infra import EgressGuard, classify_ip
from ..intel.intelligence import IntelStore

HOST_RE = re.compile(r"(?i)([a-z0-9][a-z0-9._-]+\.[a-z]{2,})")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
TOP20_TCP = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432,
]
PASSIVE_CONFIDENCE = {
    "crtsh": 0.8, "anubis": 0.7, "rapiddns": 0.65,
    "bufferover": 0.65, "wayback": 0.55, "urlscan": 0.7,
    "hackertarget": 0.6, "dns_history": 0.6, "local_cache": 0.5,
}
ACTIVE_CONFIDENCE = {"wordlist": 0.5, "permutation": 0.45, "vhost": 0.55,
                     "asn": 0.8, "tls_sni": 0.6}
CLOUD_CONFIDENCE = 0.75
PORT_CONFIDENCE = 0.9


@dataclass
class ReconEngine:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    transport: httpx.AsyncBaseTransport | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    transport: httpx.AsyncBaseTransport | None = None
                    ) -> ReconEngine:
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(db.list_scope_rules(program_id)),
                   transport=transport)

    def _normalize(self, host: str) -> str:
        return (host or "").strip().lower().rstrip(".")

    def _guard(self, host: str) -> str:
        host = self._normalize(host)
        if self.scope.rules and not self.scope.is_in_scope(host):
            raise ScopeError(f"out-of-scope recon target: {host}")
        return host

    def _in_scope(self, host: str) -> bool:
        host = self._normalize(host)
        return not self.scope.rules or self.scope.is_in_scope(host)

    def _enabled(self, kind: str) -> bool:
        enabled = self.cfg.get("recon_enabled_sources") or []
        disabled = set(self.cfg.get("recon_disabled_sources") or [])
        if kind in disabled:
            return False
        return not enabled or kind in enabled

    def _audit(self) -> AuditLog:
        return AuditLog(self.cfg.get("audit_log", "reports/audit.jsonl"))

    async def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=float(self.cfg.get("http_timeout", 20.0)),
            follow_redirects=True, transport=self.transport,
            headers={"User-Agent": self.cfg.get(
                "user_agent", USER_AGENT)})

    async def _p_crtsh(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(f"https://crt.sh/?q=%25.{root}&output=json")
        names: set[str] = set()
        if r.status_code == 200:
            for entry in r.json():
                for line in (entry.get("name_value") or "").splitlines():
                    host = line.strip().lstrip("*.").lower()
                    if host.endswith(root) and host != root:
                        names.add(host)
        return names

    async def _p_anubis(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(f"https://jldc.me/anubis/subdomains/{root}")
        if r.status_code != 200:
            return set()
        return {line.strip().lower() for line in r.text.splitlines()
                if line.strip().lower().endswith(root)
                and line.strip().lower() != root}

    async def _p_rapiddns(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(f"https://rapiddns.io/subdomain/{root}?full=1")
        return set(HOST_RE.findall(r.text.lower())) if r.status_code == 200 else set()

    async def _p_bufferover(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(f"https://dns.bufferover.run/dns?q=*.{root}")
        names: set[str] = set()
        if r.status_code == 200:
            for entry in r.json().get("FDNS_A", []):
                host = entry.split(",")[-1].strip().lower()
                if host.endswith(root) and host != root:
                    names.add(host)
        return names

    async def _p_wayback(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(
            f"http://web.archive.org/cdx/search/cdx?url=*.{root}"
            f"&output=text&fl=original&collapse=urlkey")
        return set(HOST_RE.findall(r.text.lower())) if r.status_code == 200 else set()

    async def _p_urlscan(self, client: httpx.AsyncClient, root: str) -> set[str]:
        r = await client.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{root}")
        names: set[str] = set()
        if r.status_code == 200:
            for result in r.json().get("results", []):
                host = ((result.get("page") or {}).get("domain") or "").lower()
                if host.endswith(root) and host != root:
                    names.add(host)
        return names

    async def _p_hackertarget(self, client: httpx.AsyncClient,
                              root: str) -> set[str]:
        r = await client.get(
            f"https://api.hackertarget.com/hostsearch/?q={root}")
        names: set[str] = set()
        if r.status_code == 200:
            for line in r.text.splitlines():
                host = line.split(",")[0].strip().lower()
                if host.endswith(root) and host != root:
                    names.add(host)
        return names

    async def _p_dns_history(self, client: httpx.AsyncClient,
                             root: str) -> set[str]:
        r = await client.get(f"https://api.mnemonic.no/pdns/v3/{root}")
        names: set[str] = set()
        if r.status_code == 200:
            for row in r.json().get("data", []):
                host = (row.get("query") or "").lower()
                if host.endswith(root) and host != root:
                    names.add(host)
        return names

    async def _p_local_cache(self, client: httpx.AsyncClient,
                             root: str) -> set[str]:
        names: set[str] = set()
        for target in self.db.list_targets(self.program_id):
            host = target.get("value", "").lower()
            if host.endswith(root) and host != root:
                names.add(host)
        for dns in self.db.list_dns(root, limit=500):
            host = (dns.get("name") or "").lower()
            if host.endswith(root) and host != root:
                names.add(host)
        return names

    async def _passive(self, client: httpx.AsyncClient,
                       root: str) -> dict[str, set[str]]:
        plugins = {
            "crtsh": self._p_crtsh, "anubis": self._p_anubis,
            "rapiddns": self._p_rapiddns, "bufferover": self._p_bufferover,
            "wayback": self._p_wayback, "urlscan": self._p_urlscan,
            "hackertarget": self._p_hackertarget,
            "dns_history": self._p_dns_history,
            "local_cache": self._p_local_cache,
        }
        kinds = [k for k in plugins if self._enabled(k)]
        results = await asyncio.gather(
            *(plugins[k](client, root) for k in kinds),
            return_exceptions=True)
        return {kind: (set() if isinstance(res, Exception)
                       else cast(set[str], res))
                for kind, res in zip(kinds, results, strict=False)}

    async def _active(self, client: httpx.AsyncClient,
                      root: str) -> dict[str, set[str]]:
        resolver = Resolver(self.cfg)
        words = list(DEFAULT_WORDLIST)
        found: set[str] = set()
        sem = asyncio.Semaphore(max(1, resolver.concurrency))

        async def check(prefix: str) -> None:
            host = f"{prefix}.{root}"
            async with sem:
                if await resolver.resolves(host):
                    found.add(host)

        if self._enabled("wordlist"):
            await asyncio.gather(*(check(w) for w in words))
        vhost: set[str] = set()
        if self._enabled("vhost"):
            async def vcheck(prefix: str) -> None:
                host = f"{prefix}.{root}"
                async with sem:
                    try:
                        r = await client.get(
                            f"http://{root}/", headers={"Host": host})
                        if r.status_code < 400:
                            vhost.add(host)
                    except Exception:
                        pass

            await asyncio.gather(*(vcheck(w) for w in words))
        permutation = ({h for h in permutations(found)
                         if h.endswith(root)}
                        if self._enabled("permutation") else set())
        out: dict[str, set[str]] = {}
        if self._enabled("wordlist"):
            out["wordlist"] = found
        if self._enabled("permutation"):
            out["permutation"] = permutation
        if self._enabled("vhost"):
            out["vhost"] = vhost
        return out

    async def _record_source(self, kind: str, query: str,
                             names: set[str], confidence: float,
                             raw: dict | None = None) -> int:
        source_id = self.db.create_recon_source(self.program_id, kind, query)
        count = 0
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
        self._audit().write("recon_source", kind=kind, query=query,
                            found=count, confidence=confidence)
        return source_id

    async def _record_ip_source(self, kind: str, query: str,
                                ips: set[str], confidence: float,
                                raw: dict | None = None) -> int:
        source_id = self.db.create_recon_source(self.program_id, kind, query)
        count = 0
        for ip in sorted(ips):
            info = classify_ip(ip)
            self.db.record_recon_result(
                source_id, ip, confidence,
                raw or {"kind": kind, "ip": ip}, None)
            self.db.record_ip_asset(
                self.program_id, ip, info.get("asn", ""),
                info.get("org", ""), [], [], kind)
            self.db.record_intel(self.program_id, ip, "recon", kind,
                                 int(confidence * 100), raw or {})
            count += 1
        self.db.finish_recon_source(source_id, "completed", count)
        self._audit().write("recon_source", kind=kind, query=query,
                            found=count, confidence=confidence)
        return source_id

    async def _cloud(self, root: str) -> set[str]:
        found: set[str] = set()
        for target in self.db.list_targets(self.program_id):
            host = self._normalize(target.get("value", ""))
            if not host or not self._in_scope(host):
                continue
            for dns in self.db.list_dns(host, limit=100):
                if dns.get("record_type") not in ("A", "AAAA"):
                    continue
                info = classify_ip(dns.get("value", ""))
                if info.get("cloud") or info.get("cdn"):
                    found.add(host)
                    break
        return found

    async def _asn(self, root: str) -> set[str]:
        ips: set[str] = set()
        for target in self.db.list_targets(self.program_id):
            host = self._normalize(target.get("value", ""))
            if not host or not self._in_scope(host):
                continue
            for dns in self.db.list_dns(host, limit=100):
                if dns.get("record_type") in ("A", "AAAA") and dns.get("value"):
                    ips.add(dns["value"])
        return ips

    async def _tls_sni(self, root: str,
                       candidates: set[str]) -> set[str]:
        timeout = float(self.cfg.get("http_timeout", 5.0))

        def probe(host: str) -> bool:
            try:
                context = ssl.create_default_context()
                with socket.create_connection(
                        (host, 443), timeout=timeout) as sock:
                    with context.wrap_socket(sock, server_hostname=host):
                        return True
            except Exception:
                return False

        hosts = [h for h in sorted(candidates)[:50] if self._in_scope(h)]
        results = await asyncio.gather(
            *(asyncio.to_thread(probe, h) for h in hosts))
        return {h for h, ok in zip(hosts, results, strict=False) if ok}

    def merged_assets(self) -> dict[str, dict]:
        merged: dict[str, dict] = {}
        for row in self.db.list_recon_results(self.program_id, limit=5000):
            host = row["asset_value"]
            confidence = float(row.get("confidence") or 0.0)
            current = merged.get(host)
            if current is None:
                merged[host] = {"asset": host, "confidence": confidence,
                                "sources": [row["source_id"]]}
            else:
                current["sources"].append(row["source_id"])
                current["confidence"] = max(current["confidence"], confidence)
        return merged

    def _diff(self, previous: dict, current: dict) -> dict:
        prev = previous or {}
        added = sorted(set(current) - set(prev))
        removed = sorted(set(prev) - set(current))
        changed = sorted(
            host for host in set(prev) & set(current)
            if float(prev[host].get("confidence", 0)) !=
            float(current[host].get("confidence", 0)))
        return {"added": added, "removed": removed, "changed": changed,
                "added_count": len(added), "removed_count": len(removed),
                "changed_count": len(changed)}

    async def run(self, root: str, mode: str = "passive",
                  use_queue: bool = False) -> dict:
        root = self._guard(root)
        if mode not in ("passive", "active", "full"):
            raise ValueError("mode must be passive, active, or full")
        if mode in ("active", "full"):
            enforce(root, self.cfg, "scan")
        if use_queue:
            task_id = self.db.enqueue_task(
                "recon", {"program_id": self.program_id, "root": root,
                          "mode": mode}, "recon")
            manifest = {"root": root, "mode": mode, "queued": True,
                        "task_id": task_id,
                        "finished_at": datetime.now(UTC).isoformat()}
            self.db.record_intel(self.program_id, root, "recon_manifest",
                                 "recon", 100, manifest)
            return manifest
        previous_rows = self.db.list_intel(
            self.program_id, kind="recon_manifest", asset_value=root, limit=1)
        previous = (previous_rows[0]["data"].get("merged", {})
                    if previous_rows else {})
        started_at = datetime.now(UTC).isoformat()
        source_manifest: list[dict] = []
        async with await self._client() as client:
            passive = await self._passive(client, root)
            for kind, names in passive.items():
                names = {h for h in names if self._in_scope(h)}
                sid = await self._record_source(
                    kind, root, names, PASSIVE_CONFIDENCE.get(kind, 0.5),
                    {"kind": kind, "root": root})
                source_manifest.append({"kind": kind, "source_id": sid,
                                        "count": len(names)})
            if mode in ("active", "full"):
                active = await self._active(client, root)
                for kind, names in active.items():
                    names = {h for h in names if self._in_scope(h)}
                    sid = await self._record_source(
                        kind, root, names, ACTIVE_CONFIDENCE.get(kind, 0.5),
                        {"kind": kind, "root": root})
                    source_manifest.append({"kind": kind, "source_id": sid,
                                            "count": len(names)})
            if self._enabled("cloud"):
                names = {h for h in await self._cloud(root) if self._in_scope(h)}
                sid = await self._record_source(
                    "cloud", root, names, CLOUD_CONFIDENCE,
                    {"kind": "cloud", "root": root})
                source_manifest.append({"kind": "cloud", "source_id": sid,
                                        "count": len(names)})
            if mode in ("active", "full") and self._enabled("asn"):
                ips = await self._asn(root)
                sid = await self._record_ip_source(
                    "asn", root, ips, ACTIVE_CONFIDENCE["asn"],
                    {"kind": "asn", "root": root})
                source_manifest.append({"kind": "asn", "source_id": sid,
                                        "count": len(ips)})
            if mode in ("active", "full") and self._enabled("tls_sni"):
                candidates = {t.get("value", "") for t in
                              self.db.list_targets(self.program_id)
                              if t.get("type") == "subdomain"}
                names = {h for h in await self._tls_sni(root, candidates)
                         if self._in_scope(h)}
                sid = await self._record_source(
                    "tls_sni", root, names, ACTIVE_CONFIDENCE["tls_sni"],
                    {"kind": "tls_sni", "root": root})
                source_manifest.append({"kind": "tls_sni", "source_id": sid,
                                        "count": len(names)})
        await self._map_ips(root)
        if mode == "full" and self.cfg.get("recon_port_scan", False):
            port_out = await self._ports(root)
            if port_out:
                source_manifest.append(port_out)
        if mode == "full" and self.cfg.get("recon_enrich", True):
            await self._enrich(root)
        merged = self.merged_assets()
        manifest = {
            "root": root, "mode": mode, "started_at": started_at,
            "sources": source_manifest,
            "disabled_sources": sorted(set(
                self.cfg.get("recon_disabled_sources") or [])),
            "config": {"port_scan": bool(
                self.cfg.get("recon_port_scan", False)),
                "rate": float(self.cfg.get("recon_rate", 10.0)),
                "top_ports": int(self.cfg.get("recon_top_ports", 20))},
            "assets": len(merged), "merged": merged,
            "diff": self._diff(previous, merged),
            "results": len(self.db.list_recon_results(self.program_id)),
            "finished_at": datetime.now(UTC).isoformat(),
        }
        self.db.record_intel(self.program_id, root, "recon_manifest", "recon",
                             100, manifest)
        return manifest

    async def _map_ips(self, root: str) -> None:
        seen: set[str] = set()
        for target in self.db.list_targets(self.program_id):
            if target.get("type") not in ("subdomain", "domain"):
                continue
            host = target.get("value", "")
            for dns in self.db.list_dns(host, limit=100):
                if dns.get("record_type") not in ("A", "AAAA"):
                    continue
                ip = dns.get("value", "")
                if not ip or ip in seen:
                    continue
                seen.add(ip)
                info = classify_ip(ip)
                self.db.upsert_ip(ip, info.get("asn", ""), info.get("org", ""),
                                  info.get("cloud", ""), info.get("cdn", ""),
                                  info.get("country", ""), "recon")
                ports = self.db.list_port_observations(self.program_id, host)
                services = self.db.list_service_fingerprints(
                    self.program_id, host)
                self.db.record_ip_asset(
                    self.program_id, ip, info.get("asn", ""),
                    info.get("org", ""),
                    [p.get("port") for p in ports],
                    [s.get("service") for s in services], "recon")

    async def _ports(self, root: str) -> dict | None:
        auth = self.cfg.get("authorization") or {}
        if auth.get("ports") is not True:
            try:
                enforce(root, self.cfg, "ports")
            except Exception as exc:
                source_id = self.db.create_recon_source(
                    self.program_id, "ports", root, status="error")
                self.db.finish_recon_source(source_id, "error", 0, str(exc))
                return {"kind": "ports", "source_id": source_id, "count": 0}
        guard = EgressGuard(bool(self.cfg.get("egress_guard", True)),
                            bool(self.cfg.get("allow_private", False)))
        check = guard.check(root)
        if not check.get("ok", True):
            source_id = self.db.create_recon_source(
                self.program_id, "ports", root, status="error")
            self.db.finish_recon_source(
                source_id, "error", 0,
                f"egress guard blocked {check.get('blocked_ips')}")
            return {"kind": "ports", "source_id": source_id, "count": 0}
        rate = float(self.cfg.get("recon_rate", 10.0))
        global_rate = float(self.cfg.get("rate_limit_global", 0.0) or 0.0)
        if global_rate > 0:
            rate = min(rate, global_rate)
        top = int(self.cfg.get("recon_top_ports", len(TOP20_TCP)))
        cfg = dict(self.cfg)
        cfg.update({
            "network_ports": TOP20_TCP[:top],
            "network_max_ports": top,
            "rate_limit_global": rate,
            "rate_limit_per_host": rate,
            "egress_guard": True,
            "ports_authorized": True,
        })
        from ..recon import NetworkEngine
        engine = NetworkEngine.for_program(self.db, self.program_id, cfg)
        out = await engine.collect(root)
        source_id = self.db.create_recon_source(self.program_id, "ports", root)
        self.db.record_recon_result(
            source_id, root, PORT_CONFIDENCE,
            {"kind": "ports", "root": root, "result": out}, None)
        self.db.finish_recon_source(
            source_id, "completed", int(out.get("open", 0) or 0))
        await self._map_ips(root)
        return {"kind": "ports", "source_id": source_id,
                "count": int(out.get("open", 0) or 0)}

    async def _enrich(self, root: str) -> None:
        store = IntelStore.for_program(self.db, self.program_id, self.cfg)
        for target in self.db.list_targets(self.program_id):
            if target["type"] != "subdomain":
                continue
            host = target["value"]
            try:
                await store.collect_target(host, do_http=True)
            except Exception:
                continue
            for tech in self.db.list_tech(host):
                self.db.record_tech_hit(
                    self.program_id, host, tech.get("name", ""),
                    tech.get("version", ""), "recon",
                    float(tech.get("confidence", 0.5)), target.get("id"))

    def export(self, root: str, out_dir: str) -> dict:
        root = self._guard(root)
        out = Path(out_dir)
        raw_dir = out / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        rows = self.db.list_intel(
            self.program_id, kind="recon_manifest", asset_value=root, limit=1)
        manifest = rows[0]["data"] if rows else {
            "root": root, "merged": self.merged_assets(),
            "sources": []}
        manifest_path = out / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, default=str), encoding="utf-8")
        for source in self.db.list_recon_sources(self.program_id):
            results = self.db.list_recon_results(
                self.program_id, source["id"], limit=5000)
            raw_path = raw_dir / f"{source['kind']}-{source['id']}.json"
            raw_path.write_text(
                json.dumps({"source": source, "results": results},
                           indent=2, default=str), encoding="utf-8")
        previous = (rows[1]["data"].get("merged", {})
                    if len(rows) > 1 else {})
        diff = self._diff(previous, cast(dict, manifest.get("merged", {})))
        diff_path = out / "diff.json"
        diff_path.write_text(json.dumps(diff, indent=2), encoding="utf-8")
        return {"root": root, "manifest": str(manifest_path),
                "raw_dir": str(raw_dir), "diff": str(diff_path)}

    async def import_results(self, path: str) -> dict:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        rows = data.get("assets", data) if isinstance(data, dict) else data
        source_id = self.db.create_recon_source(self.program_id, "import", path)
        count = 0
        for item in rows:
            host = item if isinstance(item, str) else item.get("host", "")
            host = self._normalize(host)
            if not host or not valid_hostname(host) or not self._in_scope(host):
                continue
            asset_id = self.db.upsert_target(self.program_id, host, "subdomain")
            self.db.record_recon_result(source_id, host, 0.5, item
                                        if isinstance(item, dict) else {},
                                        asset_id)
            count += 1
        self.db.finish_recon_source(source_id, "completed", count)
        return {"source_id": source_id, "assets": count}

    async def import_nmap(self, path: str) -> dict:
        source_id = self.db.create_recon_source(self.program_id, "nmap", path)
        count = 0
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        if text.lstrip().startswith("<"):
            root = ET.fromstring(text)
            for host in root.findall(".//host"):
                addresses = {a.get("addrtype"): a.get("addr")
                             for a in host.findall("address")}
                ip = addresses.get("ipv4") or addresses.get("ipv6") or ""
                hostnames = [h.get("name") or h.text for h in host.findall(
                    ".//hostnames/hostname") if (h.get("name") or h.text)]
                ports: list[int] = []
                services: list[str] = []
                for port in host.findall(".//ports/port"):
                    state = port.find("state")
                    if state is None or state.get("state") != "open":
                        continue
                    if port.get("portid", "").isdigit():
                        ports.append(int(cast(str, port.get("portid"))))
                    service = port.find("service")
                    if service is not None:
                        services.append(service.get("name", ""))
                for name in hostnames or [ip]:
                    if not name or not self._in_scope(name):
                        continue
                    if not valid_hostname(name) and not _is_ip(name):
                        continue
                    asset_id = self.db.upsert_target(
                        self.program_id, name, "subdomain")
                    self.db.record_recon_result(
                        source_id, name, 0.9,
                        {"kind": "nmap", "ip": ip, "ports": ports,
                         "services": services}, asset_id)
                    count += 1
                if ip:
                    self.db.record_ip_asset(
                        self.program_id, ip, "", "", ports, services, "nmap")
        else:
            for line in text.splitlines():
                if not line.startswith("Host:"):
                    continue
                left, _, right = line.partition("Ports:")
                match = re.search(r"\(([^)]+)\)", left)
                ip_match = re.search(r"Host:\s*([0-9a-fA-F:.]+)", left)
                ip = ip_match.group(1) if ip_match else ""
                host_str = cast(str, (match.group(1) if match else
                        left.split("Host:")[1].strip())).lower()
                if not host_str or not self._in_scope(host_str):
                    continue
                if not valid_hostname(host_str) and not _is_ip(host_str):
                    continue
                ports = []
                services = []
                for item in right.split(","):
                    fields = item.strip().split("/")
                    if len(fields) >= 2 and fields[0].isdigit():
                        ports.append(int(fields[0]))
                        if len(fields) >= 4:
                            services.append(fields[3])
                asset_id = self.db.upsert_target(
                    self.program_id, host_str, "subdomain")
                self.db.record_recon_result(
                    source_id, host_str, 0.9,
                    {"kind": "nmap", "ports": ports, "services": services},
                    asset_id)
                if ip:
                    self.db.record_ip_asset(
                        self.program_id, ip, "", "", ports, services, "nmap")
                count += 1
        self.db.finish_recon_source(source_id, "completed", count)
        return {"source_id": source_id, "assets": count}