"""Naabu engine — managed external port/service discovery.

Naabu (ProjectDiscovery) performs fast TCP port scanning. Enumerator
*orchestrates* Naabu — it detects/installs it, feeds it targets, collects its
JSON output, translates results into normalized port/network-service records,
and persists them into the Enumerator database (port observations, port scans,
network services, service fingerprints, and IP assets).

Naabu is never modified or replaced. All discovery logic runs inside Naabu
itself. This module only:

  * detects an installed Naabu binary (or documents how to install it)
  * runs Naabu as a short-lived CLI process against targets
  * parses Naabu's JSON output into normalized port/network-service dicts
  * records results into the Enumerator database when a Database handle is
    provided
  * exposes results through the engine return value for downstream layers

All external-process and network failures are contained so a Naabu problem
never crashes Enumerator.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.db import Database
from ..contracts import (
    Engine,
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineStatus,
    StreamResult,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.nabu")

# Default Naabu binary names / common install locations.
_NAABU_BINARY_NAMES = ["naabu", "naabu.exe"]
_NAABU_COMMON_LOCATIONS = [
    "/usr/local/bin/naabu",
    "/usr/bin/naabu",
    "/opt/naabu/naabu",
    str(Path.home() / "go" / "bin" / "naabu"),
    "C:\\Program Files\\Naabu\\naabu.exe",
    "C:\\Program Files (x86)\\Naabu\\naabu.exe",
]

# Well-known port -> service fallback used when Naabu service detection is
# disabled. Mirrors a small subset of the IANA service registry.
_PORT_SERVICE_FALLBACK: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 110: "pop3",
    111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 500: "isakmp", 512: "exec", 513: "login", 514: "shell",
    515: "printer", 587: "submission", 636: "ldaps", 990: "ftps",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql-s",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5555: "admd", 5900: "vnc", 6379: "redis", 8080: "http-proxy",
    8443: "https-alt", 9200: "elasticsearch", 27017: "mongodb",
}

# Default Naabu configuration.
_DEFAULT_NAABU_TIMEOUT = 300.0
_DEFAULT_NAABU_TOP_PORTS = 100
_DEFAULT_NAABU_CONCURRENCY = 1000
_DEFAULT_NAABU_RATE_LIMIT = 1000
_DEFAULT_NAABU_SCAN_TYPE = "syn"


@dataclass
class NaabuEngineConfig:
    """Configuration for the Naabu engine."""

    naabu_binary: str | None = None
    naabu_timeout_seconds: float = _DEFAULT_NAABU_TIMEOUT
    naabu_top_ports: int = _DEFAULT_NAABU_TOP_PORTS
    naabu_ports: list[int] | None = None
    naabu_rate_limit: int = _DEFAULT_NAABU_RATE_LIMIT
    naabu_concurrency: int = _DEFAULT_NAABU_CONCURRENCY
    naabu_scan_type: str = _DEFAULT_NAABU_SCAN_TYPE
    naabu_service_detection: bool = True
    naabu_version_detection: bool = False
    naabu_json: bool = True
    naabu_silent: bool = False
    naabu_stealth: bool = False
    record_to_db: bool = True
    confidence: float = 0.9

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> NaabuEngineConfig:
        values = config.values or {}
        raw_ports = values.get("naabu_ports")
        ports: list[int] | None = None
        if isinstance(raw_ports, list):
            ports = [int(p) for p in raw_ports if str(p).isdigit()]
        elif isinstance(raw_ports, str) and raw_ports.strip():
            ports = [
                int(p) for p in re.split(r"[,\s]+", raw_ports.strip())
                if p.isdigit()
            ]
        return cls(
            naabu_binary=values.get("naabu_binary"),
            naabu_timeout_seconds=float(
                values.get("naabu_timeout_seconds", _DEFAULT_NAABU_TIMEOUT)
            ),
            naabu_top_ports=int(
                values.get("naabu_top_ports", _DEFAULT_NAABU_TOP_PORTS)
            ),
            naabu_ports=ports,
            naabu_rate_limit=int(
                values.get("naabu_rate_limit", _DEFAULT_NAABU_RATE_LIMIT)
            ),
            naabu_concurrency=int(
                values.get("naabu_concurrency", _DEFAULT_NAABU_CONCURRENCY)
            ),
            naabu_scan_type=str(
                values.get("naabu_scan_type", _DEFAULT_NAABU_SCAN_TYPE)
            ),
            naabu_service_detection=bool(
                values.get("naabu_service_detection", True)
            ),
            naabu_version_detection=bool(
                values.get("naabu_version_detection", False)
            ),
            naabu_json=bool(values.get("naabu_json", True)),
            naabu_silent=bool(values.get("naabu_silent", False)),
            naabu_stealth=bool(values.get("naabu_stealth", False)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.9)),
        )


class NaabuEngine(Engine):
    output_format = "jsonl"
    """Naabu managed external port/service discovery engine.

    Lifecycle:
        install_check -> configure -> start -> health_check ->
        execute (run naabu, parse JSON output) -> stop -> shutdown

    ``db`` and ``program_id`` are optional. When provided, discovered
    ports are persisted via ``record_port_observation``, ``record_port_scan``,
    ``record_network_service``, ``record_service_fingerprint``, and
    ``record_ip_asset``.
    """

    def __init__(
        self,
        descriptor: EngineDescriptor,
        config: EngineConfig | None = None,
        *,
        db: Database | None = None,
        program_id: int | None = None,
    ):
        super().__init__(
            descriptor,
            config or EngineConfig(engine_id=descriptor.engine_id),
        )
        self._config = NaabuEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._naabu_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if a Naabu binary is discoverable."""
        self._naabu_binary_path = self._discover_nabu_binary()
        if self._naabu_binary_path is None:
            self._health.mark_unhealthy(
                "Naabu binary not found",
                binary=None,
                install_hint=(
                    "Install Naabu from "
                    "https://github.com/projectdiscovery/naabu "
                    "or run the engine installer (install_nabu). "
                    "Alternatively place it on PATH."
                ),
            )
            return False
        self._health.mark_healthy(
            "Naabu binary found", binary=self._naabu_binary_path
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = NaabuEngineConfig.from_engine_config(config)
        if self._config.naabu_binary:
            self._naabu_binary_path = self._config.naabu_binary
        elif not self._naabu_binary_path:
            self._naabu_binary_path = self._discover_nabu_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """Naabu is CLI-based; start is a no-op beyond validation."""
        if not self._naabu_binary_path:
            self._naabu_binary_path = self._discover_nabu_binary()
        if not self._naabu_binary_path:
            raise RuntimeError(
                "Naabu binary not found; run install_check first"
            )
        self._health.mark_healthy("Naabu ready")

    async def health_check(self) -> EngineHealth:
        """Probe Naabu via its version flag."""
        if not self._naabu_binary_path:
            self._health.mark_unhealthy("Naabu not configured")
            return self._health
        try:
            version = await self._run_version()
            if version:
                self._health.mark_healthy(
                    "Naabu reachable", naabu_version=version
                )
            else:
                self._health.mark_degraded(
                    "Naabu reachable but version unknown"
                )
        except Exception as exc:  # pragma: no cover - defensive
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """Stop any in-flight Naabu process."""
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(
                    self._process.wait(), timeout=timeout_seconds
                )
            except TimeoutError:
                try:
                    self._process.kill()
                except Exception:
                    pass
            except Exception:
                pass
            self._process = None
        for task in self._background_tasks:
            task.cancel()
        self._background_tasks.clear()
        self._health.mark_unhealthy("Naabu stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("Naabu shut down", errors=[])

    # -- controller: execution ------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        """Run Naabu against the context targets.

        Targets may be domains (Naabu resolves and scans all returned IPs)
        or IP addresses. Results are normalized port/network-service dicts
        and recorded to the database when configured.
        """
        started_at = datetime.now(UTC)
        targets = context.targets or []
        if not targets:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["no targets provided"],
            )

        if not self._naabu_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["Naabu not installed"],
            )

        program_id = context.program_id or self._program_id
        scope_rules = context.scope if isinstance(context.scope, list) else None

        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            if not target or not str(target).strip():
                continue
            targets_scanned += 1
            try:
                target_results = await self._run_nabu(str(target))
                # Scope filter (IPs are always in scope if the host is).
                if scope_rules:
                    target_results = self._filter_scope(
                        target_results, scope_rules
                    )
                discovered.extend(target_results)
                self._log(
                    f"Naabu scanned {target}: "
                    f"{len(target_results)} open ports"
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.exception(
                    "Naabu scan failed for %s: %s", target, exc
                )
                errors.append(f"{target}: {exc}")

        # Record findings to the database + intelligence layer.
        source_id = None
        if self._db is not None and program_id is not None:
            try:
                source_id = self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning(
                    "failed to record Naabu results to DB: %s", exc
                )
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        duration_ms = (completed_at - started_at).total_seconds() * 1000

        # Count unique open ports and IPs.
        open_ports = {
            (str(r.get("ip") or ""), int(r.get("port") or 0))
            for r in discovered
            if str(r.get("state") or "").lower() == "open"
        }
        ips = {str(r.get("ip") or "") for r in discovered if r.get("ip")}

        status = "completed" if not errors else "partial"
        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            targets_scanned=targets_scanned,
            raw_results=discovered,
            errors=errors,
            metrics={
                "open_ports_found": len(open_ports),
                "unique_ips": len(ips),
                "source_id": source_id,
            },
        )

    async def execute_stream(
        self, context: EngineExecutionContext
    ):
        """Async generator emitting StreamResult objects during execution."""
        result = await self.execute(context)
        yield StreamResult(
            execution_id=result.execution_id,
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={
                "status": result.status,
                "targets_scanned": result.targets_scanned,
                "metrics": result.metrics,
            },
        )
        if result.raw_results:
            for idx, item in enumerate(result.raw_results, start=1):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="finding",
                    data=item,
                )
        if result.errors:
            for idx, err in enumerate(
                result.errors, start=len(result.raw_results or []) + 1
            ):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="log",
                    data={"error": err},
                )

    # -- Naabu subprocess helpers ---------------------------------------
    def _discover_nabu_binary(self) -> str | None:
        """Locate the Naabu binary via configured path, managed dir, or PATH."""
        if self._config.naabu_binary:
            candidate = Path(self._config.naabu_binary)
            if candidate.is_file():
                return str(candidate)

        managed_dir = (
            Path(__file__).resolve().parent.parent.parent.parent
            / "engines" / "naabu"
        )
        # Request binary via EngineManager (dynamic discovery).
        try:
            from .. import manager as _manager_mod
            _mgr = getattr(self, "_manager", None) or getattr(self, "engine_manager", None) or getattr(self, "manager", None)
            if _mgr is None:
                _mgr = _manager_mod.EngineManager()
            _resolved = _mgr.get_binary(self.engine_id)
            if _resolved:
                return _resolved
        except Exception:
            pass
        for name in _NAABU_BINARY_NAMES:
            candidate = managed_dir / name
            if candidate.is_file():
                return str(candidate)

        for name in _NAABU_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found

        for location in _NAABU_COMMON_LOCATIONS:
            if Path(location).is_file():
                return location
        return None

    def _build_command(self, target: str) -> list[str]:
        """Build the Naabu command line for a target."""
        cmd = [self._naabu_binary_path or "naabu", "-host", target]

        if self._config.naabu_ports:
            cmd.extend(["-ports", ",".join(str(p) for p in self._config.naabu_ports)])
        elif self._config.naabu_top_ports > 0:
            cmd.extend(["-top-ports", str(self._config.naabu_top_ports)])

        cmd.extend(["-scan-type", self._config.naabu_scan_type])
        cmd.extend(["-rate-limit", str(self._config.naabu_rate_limit)])
        cmd.extend(["-c", str(self._config.naabu_concurrency)])

        if self._config.naabu_json:
            cmd.append("-json")
        if self._config.naabu_silent:
            cmd.append("-silent")
        if self._config.naabu_service_detection:
            cmd.append("-s")
        if self._config.naabu_version_detection:
            cmd.append("-version")
        if self._config.naabu_stealth:
            cmd.extend(["-stealth"])

        # Naabu writes JSON lines to stdout by default when -json is set;
        # no -o flag needed so we can stream-parse stdout.
        return cmd

    async def _run_version(self) -> str | None:
        try:
            proc = await asyncio.create_subprocess_exec(
                self._naabu_binary_path or "naabu",
                "-version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=15
                )
            except asyncio.TimeoutError:
                proc.kill()
                return None
            if proc.returncode == 0:
                text = (
                    (stdout or b"") + b"\n" + (stderr or b"")
                ).decode("utf-8", "replace").strip()
                match = re.search(r"v?(\d+\.\d+\.\d+)", text)
                return match.group(1) if match else (text or None)
            return None
        except Exception:
            return None

    async def _run_nabu(self, target: str) -> list[dict[str, Any]]:
        """Run Naabu against a single target and parse its JSON output."""
        cmd = self._build_command(target)
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        self._process = process
        try:
            stdout, stderr = await asyncio.wait_for(
                process.communicate(),
                timeout=self._config.naabu_timeout_seconds,
            )
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            self._process = None
            raise TimeoutError(
                f"Naabu timed out after "
                f"{self._config.naabu_timeout_seconds}s for {target}"
            )
        finally:
            self._process = None

        stderr_text = (stderr or b"").decode("utf-8", "replace").strip()
        if process.returncode not in (0, 1) and stderr_text:
            # Naabu returns non-zero on some errors; surface as warning.
            logger.warning(
                "Naabu exited %s for %s: %s",
                process.returncode, target, stderr_text[:500],
            )

        raw_text = (stdout or b"").decode("utf-8", "replace")
        return self._parse_nabu_json(raw_text, target)

    def _parse_nabu_json(
        self, raw_text: str, target: str
    ) -> list[dict[str, Any]]:
        """Parse Naabu JSON line output into normalized port dicts."""
        results: list[dict[str, Any]] = []
        seen: set[tuple[str, int, str]] = set()
        for entry in self._run_parser(raw_text):
            if not isinstance(entry, dict):
                continue

            ip = str(entry.get("ip") or "").strip()
            port_raw = entry.get("port")
            try:
                port = int(port_raw)
            except (TypeError, ValueError):
                continue
            if port <= 0:
                continue

            protocol = str(entry.get("proto") or "tcp").lower()
            state = str(entry.get("status") or "open").lower()
            if state != "open":
                continue

            service = str(entry.get("service") or "").strip()
            if not service:
                service = _PORT_SERVICE_FALLBACK.get(port, "unknown")

            version = str(entry.get("version") or "").strip()
            if not version:
                version = str(entry.get("banner") or "").strip()

            ttl = entry.get("ttl")
            timestamp = str(entry.get("timestamp") or "")

            key = (ip, port, protocol)
            if key in seen:
                continue
            seen.add(key)

            results.append({
                "result_id": str(uuid.uuid4()),
                "title": f"Port {port}/{protocol} on {ip} is open",
                "description": (
                    f"{ip}:{port}/{protocol} is open ({service})"
                    + (f" — {version}" if version else "")
                ),
                "target": target,
                "endpoint": f"{ip}:{port}",
                "asset": target,
                "severity": "info",
                "confidence": "high",
                "confidence_score": self._config.confidence,
                "source_engine": "naabu",
                "discovery_method": "port_scan",
                "subdomain_source": "naabu",
                "ip": ip,
                "port": port,
                "protocol": protocol,
                "state": "open",
                "service": service,
                "version": version,
                "banner": version,
                "ttl": ttl,
                "timestamp": timestamp or datetime.now(UTC).isoformat(),
                "raw_nabu_entry": entry,
            })
        return results

    def _filter_scope(
        self, results: list[dict[str, Any]],
        scope_rules: list[dict],
    ) -> list[dict[str, Any]]:
        """Filter results to in-scope assets using ProgramScope."""
        try:
            from ...core.scope import ProgramScope

            scope = ProgramScope.from_rules(scope_rules)
        except Exception:
            return results
        filtered: list[dict[str, Any]] = []
        for item in results:
            ip = str(item.get("ip") or "")
            target = str(item.get("target") or "")
            # Keep if either the IP or the original target is in scope.
            if scope.is_in_scope(ip) or scope.is_in_scope(target):
                filtered.append(item)
        return filtered

    # -- persistence ----------------------------------------------------
    def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int | None:
        """Persist Naabu results as recon results + port observations,
        port scans, network services, service fingerprints, and IP assets."""
        if self._db is None:
            return None

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="naabu",
            query=f"naabu {','.join(targets)}",
            status="completed",
        )

        # Track per-IP ports/services for IP asset upsert.
        per_ip_ports: dict[str, set[int]] = {}
        per_ip_services: dict[str, set[str]] = {}

        count = 0
        for item in results:
            ip = str(item.get("ip") or "")
            port = int(item.get("port") or 0)
            protocol = str(item.get("protocol") or "tcp")
            service = str(item.get("service") or "")
            version = str(item.get("version") or "")
            target = str(item.get("target") or "")
            if port <= 0:
                continue

            if ip:
                per_ip_ports.setdefault(ip, set()).add(port)
                if service:
                    per_ip_services.setdefault(ip, set()).add(service)

            # 1) Recon result (feeds asset/intelligence views).
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=target or ip,
                confidence=float(item.get("confidence_score", 0.9)),
                raw=item,
            )

            # 2) Port observation (historical observations).
            try:
                self._db.record_port_observation(
                    program_id=program_id,
                    asset_value=target or ip,
                    ip=ip,
                    port=port,
                    protocol=protocol,
                    service=service,
                    banner=str(item.get("banner") or ""),
                    version=version,
                    source="naabu",
                    raw_data={
                        "naabu": item.get("raw_nabu_entry") or item,
                        "target": target,
                        "ttl": item.get("ttl"),
                    },
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("record_port_observation failed: %s", exc)

            # 3) Port scan (current state snapshot).
            try:
                self._db.record_port_scan(
                    program_id=program_id,
                    asset_value=target or ip,
                    ip=ip,
                    port=port,
                    protocol=protocol,
                    state="open",
                    service=service,
                    version=version,
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("record_port_scan failed: %s", exc)

            # 4) Network service (service-centric inventory).
            try:
                self._db.record_network_service(
                    program_id=program_id,
                    asset_value=target or ip,
                    ip=ip,
                    port=port,
                    protocol=protocol,
                    service=service,
                    version=version,
                    category=self._classify_service(service),
                    risk_level="informational",
                    confidence=int(self._config.confidence * 100),
                    source="naabu",
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("record_network_service failed: %s", exc)

            # 5) Service fingerprint (banner/version evidence).
            try:
                fingerprint = self._build_fingerprint(
                    ip, port, protocol, service, version, item
                )
                self._db.record_service_fingerprint(
                    program_id=program_id,
                    asset_value=target or ip,
                    port=port,
                    protocol=protocol,
                    service=service,
                    version=version,
                    fingerprint=fingerprint,
                    source="naabu",
                    confidence=int(self._config.confidence * 100),
                )
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("record_service_fingerprint failed: %s", exc)

            count += 1

        # 6) IP assets with aggregated ports/services.
        if self._db is not None:
            for ip, ports in per_ip_ports.items():
                services = sorted(per_ip_services.get(ip, set()))
                try:
                    self._db.record_ip_asset(
                        program_id=program_id,
                        ip=ip,
                        ports=sorted(ports),
                        services=services,
                        source="naabu",
                    )
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug("record_ip_asset failed: %s", exc)

        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )
        logger.info(
            "Recorded %d Naabu port results for program %s", count, program_id
        )
        return source_id

    @staticmethod
    def _classify_service(service: str) -> str:
        """Map a service name to a category for the network service inventory."""
        s = (service or "").lower()
        if any(k in s for k in ("ssh", "rdp", "ms-wbt", "vnc")):
            return "remote_access"
        if any(k in s for k in ("http", "https", "proxy", "socks")):
            return "web"
        if any(k in s for k in ("sql", "mysql", "postgres", "mongo", "redis",
                               "elasticsearch", "db")):
            return "database"
        if any(k in s for k in ("domain", "dns", "ldap", "smb", "netbios",
                               "microsoft-ds", "kerberos")):
            return "directory"
        if any(k in s for k in ("ssh", "ftp", "smtp", "imap", "pop3", "dns")):
            return "mail"
        if any(k in s for k in ("ftp", "smtp", "mail", "imaps", "pop3s")):
            return "mail"
        return "other"

    @staticmethod
    def _build_fingerprint(
        ip: str, port: int, protocol: str, service: str,
        version: str, item: dict[str, Any],
    ) -> str:
        """Build a stable service fingerprint string."""
        parts = [ip, str(port), protocol, service]
        if version:
            parts.append(version)
        return "|".join(parts)

    def _log(self, message: str) -> None:  # pragma: no cover - debugging
        logger.info(message)

    def get_logs(self) -> list[str]:
        return list(self._scan_logs)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<NaabuEngine {self.engine_id} "
            f"binary={self._naabu_binary_path} "
            f"status={self.status.value}>"
        )
