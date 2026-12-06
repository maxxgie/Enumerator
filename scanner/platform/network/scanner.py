"""Enterprise network discovery orchestrator.

The scanner persists normalized network services, port scans, banner evidence,
service versions, exposures, and timeline events while retaining the legacy
port observation tables for backwards compatibility.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..infra.infrastructure import classify_ip
from ..infra.security import EgressGuard
from ..network.banner import BannerGrabber
from ..network.network_risk import NetworkRiskEngine
from ..network.port_scanner import PortScanner
from ..network.protocols import SERVICE_BY_PORT
from ..network.service_detector import ServiceDetector
from ..ops.ratelimit import RateLimiter


def _now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


@dataclass
class NetworkScanner:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    connector: Callable[[str, int, float], dict] | None = None

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    connector: Callable[[str, int, float], dict] | None = None
                    ) -> NetworkScanner:
        rules = db.list_scope_rules(program_id)
        return cls(db=db, program_id=program_id, cfg=cfg or {},
                   scope=ProgramScope.from_rules(rules), connector=connector)

    def _guard(self, asset: str) -> str:
        asset = normalize_asset(asset)
        if self.scope.rules and not self.scope.is_in_scope(asset):
            raise ScopeError(f"out-of-scope network target: {asset}")
        return asset

    def _resolve(self, asset: str) -> list[str]:
        try:
            ipaddress.ip_address(asset)
            return [asset]
        except ValueError:
            pass
        rows = self.db.list_dns(asset, limit=200)
        ips = [r["value"] for r in rows
               if r.get("record_type") in ("A", "AAAA") and r.get("value")]
        if ips:
            return sorted(set(ips))
        try:
            infos = socket.getaddrinfo(asset, None)
        except OSError:
            return []
        return sorted({i[4][0] for i in infos})

    async def collect(self, asset: str) -> dict:
        asset = self._guard(asset)
        if not self.cfg.get("network_enabled", True):
            return {"asset": asset, "skipped": True,
                    "reason": "network collection disabled"}
        max_hosts = int(self.cfg.get("network_max_hosts", 5))
        timeout = float(self.cfg.get("network_timeout", 3.0))
        ports = list(self.cfg.get("network_ports") or list(SERVICE_BY_PORT))
        ports = ports[:int(self.cfg.get("network_max_ports", 50))]
        udp_ports = list(self.cfg.get("network_udp_ports") or [])
        limiter = RateLimiter(float(self.cfg.get("rate_limit_global", 0.0)),
                              float(self.cfg.get("rate_limit_per_host", 0.0)))
        guard = EgressGuard(bool(self.cfg.get("egress_guard", True)),
                            bool(self.cfg.get("allow_private", False)))
        grabber = BannerGrabber(self.connector)
        scanner = PortScanner(grabber, bool(self.cfg.get("udp_enabled", False)))
        detector = ServiceDetector()
        risk = NetworkRiskEngine()
        ips = (await asyncio.to_thread(self._resolve, asset))[:max_hosts]
        if not ips:
            return {"asset": asset, "ips": 0, "open": 0, "ports": ports}
        observed = 0
        for ip in ips:
            check = guard.check(ip)
            if not check.get("ok", True):
                self.db.add_network_timeline(
                    self.program_id, asset, "network_blocked",
                    new_value=ip, source="egress_guard")
                continue
            info = classify_ip(ip)
            self.db.record_network_asset(
                self.program_id, ip, "ip", asn=info.get("asn", ""),
                org=info.get("org", ""), cloud=info.get("cloud", ""),
                cdn=info.get("cdn", ""), source="network", confidence=80,
                metadata=info)
            self.db.relate(self.program_id, "host", asset, "ip", ip,
                           "resolves_to", 80)
            await asyncio.to_thread(limiter.wait, ip)
            for protocol, port_list in (("tcp", ports), ("udp", udp_ports)):
                scan_results = await asyncio.to_thread(
                    scanner.scan, asset, ip, port_list, timeout, protocol)
                for result in scan_results:
                    port = result["port"]
                    fact = detector.detect(port, result.get("banner", ""),
                                           result.get("tls"), protocol)
                    assessment = risk.evaluate(fact)
                    self.db.record_port_scan(
                        self.program_id, asset, ip, port, protocol, "open",
                        fact["service"], fact["version"],
                        bool(result.get("tls")))
                    self.db.record_network_service(
                        self.program_id, asset, ip, port, protocol,
                        fact["service"], fact["category"], fact["version"],
                        assessment["severity"], fact["confidence"])
                    if result.get("banner"):
                        import hashlib
                        digest = hashlib.sha256(
                            result["banner"].encode("utf-8", "replace")).hexdigest()
                        self.db.record_banner_evidence(
                            self.program_id, asset, ip, port, protocol,
                            result["banner"], digest)
                    if fact["version"]:
                        self.db.record_service_version(
                            self.program_id, asset, fact["service"],
                            fact["product"], fact["version"],
                            fact["confidence"])
                    if assessment["score"] >= 20:
                        self.db.record_network_exposure(
                            self.program_id, asset,
                            f"service:{fact['service']}",
                            assessment["severity"], assessment["score"],
                            {"port": port, "protocol": protocol,
                             "version": fact["version"],
                             "reasons": assessment["reasons"]})
                    self.db.record_port_observation(
                        self.program_id, asset, ip, port, protocol,
                        fact["service"], result.get("banner", ""),
                        fact["version"], bool(result.get("tls")),
                        (result.get("tls") or {}).get("subject", ""),
                        (result.get("tls") or {}).get("issuer", ""),
                        result.get("response_hash", ""),
                        {"tls": result.get("tls") or {},
                         "error": result.get("error", "")})
                    self.db.record_service_fingerprint(
                        self.program_id, asset, port, protocol,
                        fact["service"], fact["version"],
                        fact["fingerprint"], "network", fact["confidence"])
                    self.db.relate(
                        self.program_id, "ip", ip, "service",
                        f"{ip}:{port}/{fact['service']}", "exposes", 70)
                    self.db.add_network_timeline(
                        self.program_id, asset, "port_observed",
                        new_value=f"{ip}:{port}/{fact['service']}",
                        source="network")
                    observed += 1
        self.db.record_network_asset(
            self.program_id, asset, "host", source="network", confidence=80,
            metadata={"ips": ips, "ports": ports, "udp_ports": udp_ports})
        self.db.record_intel(
            self.program_id, asset, "network", "network", 80,
            {"ips": ips, "open_ports": observed, "ports": ports,
             "udp_ports": udp_ports})
        self.db.add_timeline(self.program_id, asset, "network_collected",
                             source="network")
        return {"asset": asset, "ips": len(ips), "open": observed,
                "ports": ports, "udp_ports": udp_ports}

    async def collect_queued(self, asset: str) -> dict:
        from ..infra.queue import AsyncWorker, DBQueue
        asset = self._guard(asset)
        queue_name = f"network:{self.program_id}"
        queue = DBQueue(self.db, queue_name)
        queue.add(asset)

        async def runner(root: str | None) -> dict:
            return await self.collect(root or asset)

        worker = AsyncWorker(self.db, runner, f"network-{self.program_id}",
                             queue=queue_name, poll_interval=0.1)
        await worker.run_forever(max_idle=1)
        return {"asset": asset, "queued": 1, "processed": worker.processed,
                "failed": worker.failed, "queue": queue_name}

    def history(self, asset: str) -> list[dict]:
        return self.db.list_network_timeline(self.program_id, normalize_asset(asset))

    def summary(self) -> dict:
        return {
            "assets": self.db.list_network_assets(self.program_id),
            "scans": self.db.list_port_scans(self.program_id),
            "services": self.db.list_network_services(self.program_id),
            "banners": self.db.list_banner_evidence(self.program_id),
            "versions": self.db.list_service_versions(self.program_id),
            "exposures": self.db.list_network_exposures(self.program_id),
            "timeline": self.db.list_network_timeline(self.program_id),
        }