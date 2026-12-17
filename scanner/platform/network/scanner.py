"""Enterprise network discovery orchestrator.

The scanner persists normalized network services, port scans, banner evidence,
service versions, exposures, and timeline events while retaining the legacy
port observation tables for backwards compatibility.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import threading
from collections.abc import Callable
from typing import cast
from dataclasses import dataclass, field
from datetime import UTC, datetime

from ...core.db import Database
from ...core.scope import ProgramScope, ScopeError
from ..infra.infrastructure import classify_ip
from ..infra.security import EgressGuard
from ..network.banner import BannerGrabber
from ..network.events import DEFAULT_BUS, NetworkEvent, NetworkEventBus, attach_timeline_sink
from ..network.network_risk import NetworkRiskEngine
from ..network.port_scanner import PortScanner, resolve_port_profile
from ..network.service_detector import ServiceDetector
from ..ops.ratelimit import RateLimiter


def _now() -> str:
    return datetime.now(UTC).isoformat()


def normalize_asset(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _flatten_cfg(cfg: dict | None) -> dict:
    """Accept flat cfg dicts and nested ``{"settings": {...}}`` shapes.

    CLI callers pass ``load_config(...).model_dump()`` (nested), while
    ``collect`` historically read flat keys — configured ports, timeouts,
    rates, and UDP settings were silently ignored on those paths. Flat
    keys win over nested settings on conflicts.
    """
    if cfg is None:
        return {}
    if hasattr(cfg, "model_dump"):
        cfg = cfg.model_dump()  # type: ignore[attr-defined]
    raw = dict(cfg)
    settings = raw.get("settings")
    if not isinstance(settings, dict):
        return raw
    merged = dict(settings)
    merged.update({k: v for k, v in raw.items() if k != "settings"})
    return merged


@dataclass
class NetworkScanner:
    db: Database
    program_id: int
    cfg: dict = field(default_factory=dict)
    scope: ProgramScope = field(default_factory=ProgramScope)
    connector: Callable[[str, int, float], dict] | None = None
    authorized: bool | None = None
    events: NetworkEventBus | None = None
    _persistence_attached: bool = field(default=False, repr=False)

    @classmethod
    def for_program(cls, db: Database, program_id: int, cfg: dict | None = None,
                    connector: Callable[[str, int, float], dict] | None = None,
                    authorized: bool | None = None
                    ) -> NetworkScanner:
        rules = db.list_scope_rules(program_id)
        flat = _flatten_cfg(cfg)
        return cls(db=db, program_id=program_id, cfg=flat,
                   scope=ProgramScope.from_rules(rules), connector=connector,
                   authorized=authorized)

    def _guard(self, asset: str) -> str:
        asset = normalize_asset(asset)
        if not self.scope.rules:
            raise ScopeError(
                f"no scope rules configured for program {self.program_id}; "
                f"refusing network scan of {asset}")
        if not self.scope.is_in_scope(asset):
            raise ScopeError(f"out-of-scope network target: {asset}")
        return asset

    def _ip_allowed(self, asset: str, ip: str) -> bool:
        """Resolved IPs must not match deny rules; the asset hostname being
        in scope (or the IP itself) allows the probe."""
        for rule in self.scope.rules:
            if (rule.get("kind") or "allow").lower() == "deny" \
                    and self.scope._match(ip, rule):
                return False
        return self.scope.is_in_scope(asset) or self.scope.is_in_scope(ip)

    def _ports_authorized(self) -> bool | None:
        """Central ports authorization.

        Explicit ``authorized=`` wins, then ``cfg["ports_authorized"]``,
        then authorization shapes used by existing callers
        (``authorization``/``auth`` dicts with ``ports: true`` or an
        actions list). ``None`` means no authorization information was
        supplied (legacy callers gate at their own layer).
        """
        if self.authorized is not None:
            return self.authorized
        cfg = self.cfg
        if isinstance(cfg.get("ports_authorized"), bool):
            return bool(cfg["ports_authorized"])
        auth = cfg.get("authorization") or cfg.get("auth")
        if isinstance(auth, dict) and auth:
            if auth.get("ports") is True:
                return True
            if "ports" in auth:
                return bool(auth.get("ports"))
            actions = auth.get("actions") or auth.get("allowed_actions") or []
            if actions:
                return "ports" in actions
        if isinstance(auth, (list, tuple, set)) and auth:
            return "ports" in auth
        actions = cfg.get("actions") or cfg.get("allowed_actions")
        if actions:
            return "ports" in actions
        return None

    def _require_ports_authorization(self) -> None:
        if self._ports_authorized() is False:
            raise ScopeError(
                "port scanning is not authorized for this program "
                "(authorization does not include 'ports'); pass "
                "authorized=True only with explicit permission")

    def _ensure_event_persistence(self) -> None:
        """Attach the persistent timeline sink once (bus-level dedupe)."""
        if self._persistence_attached:
            return
        self._persistence_attached = True
        bus = self.events or DEFAULT_BUS
        attach_timeline_sink(bus, self.db, key=self.program_id)

    def _emit(self, kind: str, asset: str, **data: object) -> None:
        bus = self.events or DEFAULT_BUS
        payload = dict(data)
        bus.emit(NetworkEvent(kind=kind, program_id=self.program_id,
                              asset=asset, data=payload))
        # Phase 4/Phase 20 bridge: mirror onto the universal platform
        # event bus so every module can react to discovery events.
        try:
            from ..contracts.events import DEFAULT_BUS as PLATFORM_BUS

            PLATFORM_BUS.bridge_network_event(
                kind, self.program_id, asset=asset, data=payload)
        except Exception:
            pass

    def _bridge_candidate(self, asset: str, ip: str, port: int,
                          protocol: str, fact: dict, assessment: dict,
                          result: dict) -> int | None:
        """Exposure -> deduped vuln candidate (never a direct finding).

        Submission goes through the shared finding lifecycle
        (Phase 8): dedup on (class, location) across all source
        modules, ``rule=module:network``, and lifecycle events on
        the platform bus. The evidence digest is recorded by the
        lifecycle when present.
        """
        from ..contracts.lifecycle import FindingLifecycle

        vuln_class = f"network_exposure:{fact['service']}"
        location = f"{asset}:{port}/{protocol}"
        score = int(assessment.get("score") or 0)
        confidence = "high" if score >= 70 else (
            "medium" if score >= 40 else "low")
        banner = result.get("banner") or ""
        digest = result.get("response_hash") or hashlib.sha256(
            banner.encode("utf-8", "replace")).hexdigest()
        try:
            submitted = FindingLifecycle(self.db).submit(
                self.program_id, "network", vuln_class,
                location=location, confidence=confidence,
                evidence_digest=digest if banner else "")
            return submitted["candidate_id"]
        except Exception:  # bridge must not break scanning
            return None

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
        return sorted({cast(str, i[4][0]) for i in infos})

    async def collect(self, asset: str, *, profile: str | None = None,
                      ports: list[int] | None = None,
                      concurrency: int | None = None,
                      progress: Callable[[dict], None] | None = None,
                      cancel: threading.Event | None = None,
                      resume_ports: set[int] | None = None) -> dict:
        asset = self._guard(asset)
        self._require_ports_authorization()
        self._ensure_event_persistence()
        if not self.cfg.get("network_enabled", True):
            return {"asset": asset, "skipped": True,
                    "reason": "network collection disabled"}
        max_hosts = int(self.cfg.get("network_max_hosts", 5))
        timeout = float(self.cfg.get("network_timeout", 3.0))
        profile_name = (profile or self.cfg.get("network_profile")
                        or "common").lower()
        if ports is not None:
            selected = [int(p) for p in ports]
        else:
            selected = resolve_port_profile(
                profile_name, self.cfg.get("network_ports"))
            if profile is None and profile_name == "common":
                selected = selected[:int(
                    self.cfg.get("network_max_ports", 50))]
        ports = selected
        udp_ports = list(self.cfg.get("network_udp_ports") or [])
        rate_global = float(self.cfg.get("rate_limit_global", 0.0) or 0.0)
        rate_host = float(self.cfg.get("rate_limit_per_host", 0.0) or 0.0)
        limiter = RateLimiter(rate_global, rate_host)
        limiter_lock = threading.Lock()

        def _wait(ip: str) -> None:
            with limiter_lock:
                limiter.wait(ip)

        wait_cb = _wait if (rate_global > 0 or rate_host > 0) else None
        workers = max(1, int(concurrency
                             or self.cfg.get("network_concurrency", 20)
                             or 20))
        guard = EgressGuard(bool(self.cfg.get("egress_guard", True)),
                            bool(self.cfg.get("allow_private", False)))
        grabber = BannerGrabber(self.connector)
        scanner = PortScanner(
            grabber, bool(self.cfg.get("udp_enabled", False)),
            concurrency=workers, wait=wait_cb)
        detector = ServiceDetector()
        risk = NetworkRiskEngine()
        ips = (await asyncio.to_thread(self._resolve, asset))[:max_hosts]
        if not ips:
            self._emit("discovery_completed", asset, ips=0, open=0,
                       profile=profile_name)
            return {"asset": asset, "ips": 0, "open": 0, "ports": ports,
                    "profile": profile_name,
                    "states": {"open": 0, "closed": 0, "filtered": 0}}
        observed = 0
        counts: dict[str, int] = {"open": 0, "closed": 0, "filtered": 0}
        for ip in ips:
            check = guard.check(ip)
            if not check.get("ok", True):
                self.db.add_network_timeline(
                    self.program_id, asset, "network_blocked",
                    new_value=ip, source="egress_guard")
                continue
            if not self._ip_allowed(asset, ip):
                self.db.add_network_timeline(
                    self.program_id, asset, "network_blocked",
                    new_value=ip, source="scope")
                continue
            info = classify_ip(ip)
            self.db.record_network_asset(
                self.program_id, ip, "ip", asn=info.get("asn", ""),
                org=info.get("org", ""), cloud=info.get("cloud", ""),
                cdn=info.get("cdn", ""), source="network", confidence=80,
                metadata=info)
            self.db.relate(self.program_id, "host", asset, "ip", ip,
                           "resolves_to", 80)
            self._emit("host_discovered", asset, ip=ip)
            for protocol, port_list in (("tcp", ports), ("udp", udp_ports)):
                scan_results = await asyncio.to_thread(
                    scanner.scan, asset, ip, port_list, timeout, protocol,
                    progress, cancel, resume_ports)
                for result in scan_results:
                    port = result["port"]
                    state = result.get("state") or "open"
                    counts[state] = counts.get(state, 0) + 1
                    fact = detector.detect(port, result.get("banner", ""),
                                           result.get("tls"), protocol)
                    assessment = risk.evaluate(fact)
                    is_open = state == "open"
                    self.db.record_port_scan(
                        self.program_id, asset, ip, port, protocol, state,
                        fact["service"] if is_open else "",
                        fact["version"] if is_open else "",
                        bool(result.get("tls")) if is_open else False)
                    if not is_open:
                        self.db.add_network_timeline(
                            self.program_id, asset, "port_state_changed",
                            new_value=f"{ip}:{port}/{protocol}:{state}",
                            source="network")
                        self._emit("port_state_changed", asset, ip=ip,
                                   port=port, protocol=protocol,
                                   state=state)
                        continue
                    self.db.record_network_service(
                        self.program_id, asset, ip, port, protocol,
                        fact["service"], fact["category"], fact["version"],
                        assessment["severity"], fact["confidence"])
                    if result.get("banner"):
                        digest = result.get("response_hash") or (
                            hashlib.sha256(result["banner"].encode(
                                "utf-8", "replace")).hexdigest())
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
                        self._bridge_candidate(asset, ip, port, protocol,
                                               fact, assessment, result)
                    self.db.record_port_observation(
                        self.program_id, asset, ip, port, protocol,
                        fact["service"], result.get("banner", ""),
                        fact["version"], bool(result.get("tls")),
                        (result.get("tls") or {}).get("subject", ""),
                        (result.get("tls") or {}).get("issuer", ""),
                        result.get("response_hash", ""),
                        {"tls": result.get("tls") or {},
                         "error": result.get("error", ""),
                         "state": state})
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
                    self._emit("port_discovered", asset, ip=ip, port=port,
                               protocol=protocol,
                               service=fact["service"],
                               version=fact["version"])
                    self._emit("service_identified", asset, ip=ip,
                               port=port, protocol=protocol,
                               service=fact["service"],
                               category=fact["category"],
                               version=fact["version"],
                               confidence=fact["confidence"],
                               os_hint=fact.get("os_hint", ""))
                    self._emit("technology_detected", asset,
                               service=fact["service"],
                               category=fact["category"])
                    if result.get("tls"):
                        tls_info = result.get("tls") or {}
                        self._emit(
                            "certificate_discovered", asset, ip=ip,
                            port=port,
                            subject=tls_info.get("subject", ""),
                            issuer=tls_info.get("issuer", ""),
                            subject_alt_name=tls_info.get(
                                "subject_alt_name", ""),
                            not_valid_after=tls_info.get(
                                "not_valid_after", ""))
                    observed += 1
        ports_meta = ports if len(ports) <= 500 else (
            f"profile:{profile_name}({len(ports)} ports)")
        self.db.record_network_asset(
            self.program_id, asset, "host", source="network", confidence=80,
            metadata={"ips": ips, "ports": ports_meta,
                      "udp_ports": udp_ports, "profile": profile_name,
                      "states": counts})
        self.db.record_intel(
            self.program_id, asset, "network", "network", 80,
            {"ips": ips, "open_ports": observed, "ports": ports_meta,
             "udp_ports": udp_ports, "profile": profile_name,
             "states": counts})
        self.db.add_timeline(self.program_id, asset, "network_collected",
                             source="network")
        cancelled = bool(cancel is not None and cancel.is_set())
        self._emit("discovery_completed", asset, ips=len(ips),
                   open=observed, states=dict(counts),
                   profile=profile_name, cancelled=cancelled)
        return {"asset": asset, "ips": len(ips), "open": observed,
                "ports": ports, "udp_ports": udp_ports,
                "profile": profile_name, "states": counts,
                "cancelled": cancelled}

    async def collect_queued(self, asset: str, **collect_kwargs) -> dict:
        from ..infra.queue import AsyncWorker, DBQueue
        asset = self._guard(asset)
        queue_name = f"network:{self.program_id}"
        queue = DBQueue(self.db, queue_name)
        queue.add(asset)

        async def runner(root: str | None) -> dict:
            return await self.collect(root or asset, **collect_kwargs)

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