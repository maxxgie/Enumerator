"""Port/service scanning engine — wraps ``PortScanner`` from the platform
network package.

Performs TCP port discovery on a target host using bounded concurrency.
Authorization is enforced by the caller (pipeline checks ``authorization``
config before scheduling this engine).
"""

from __future__ import annotations

import asyncio
import logging
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
from ...platform.network.port_scanner import (
    PortScanner,
    resolve_port_profile,
)
from ..contracts import (
    Engine,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineStatus,
    StreamResult,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.ports")

# Top-20 TCP ports (mirrors platform default).
_TOP20_TCP = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 3306, 3389, 5432,
]


@dataclass
class PortsEngineConfig:
    """Configuration for the ports engine."""

    record_to_db: bool = True
    confidence: float = 0.9
    top_ports: int = 20
    concurrency: int = 10
    timeout: float = 3.0
    profile: str = "fast"

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> PortsEngineConfig:
        values = config.values or {}
        return cls(
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.9)),
            top_ports=int(values.get("recon_top_ports", 20)),
            concurrency=int(values.get("recon_port_concurrency", 10)),
            timeout=float(values.get("recon_port_timeout", 3.0)),
            profile=str(values.get("recon_port_profile", "fast")),
        )


class PortsEngine(Engine):
    """TCP port/service scanner wrapping ``PortScanner``."""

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
        self._config = PortsEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._health = EngineHealth(status=EngineStatus.UNHEALTHY)

    async def install_check(self) -> bool:
        self._health.mark_healthy("Ports engine ready (no binary)")
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = PortsEngineConfig.from_engine_config(config)
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        self._health.mark_healthy("Ports engine ready")

    async def health_check(self) -> EngineHealth:
        self._health.mark_healthy("Ports engine healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        self._health.mark_unhealthy("Ports engine stopped")

    async def shutdown(self) -> None:
        await self.stop()

    def _resolve_ip(self, host: str) -> str | None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                if ":" not in addr:
                    return addr
        except OSError:
            pass
        return None

    def _ports_to_scan(self) -> list[int]:
        profile = resolve_port_profile(self._config.profile)
        if profile:
            return profile
        top = min(self._config.top_ports, len(_TOP20_TCP))
        return _TOP20_TCP[:top]

    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        started_at = datetime.now(UTC)
        targets = context.targets or []
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []

        program_id = context.program_id or self._program_id

        if not targets:
            errors.append("no targets provided for port scan")
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=errors,
            )

        scope_rules = context.scope if isinstance(context.scope, list) else None

        ports = self._ports_to_scan()
        scanner = PortScanner(
            concurrency=self._config.concurrency,
        )

        open_count = 0
        for target in targets:
            host = target.strip().lower().rstrip(".")
            if not host:
                continue
            if scope_rules:
                from ...core.scope import ProgramScope

                scope = ProgramScope.from_rules(scope_rules)
                if not scope.is_in_scope(host):
                    continue
            ip = await asyncio.to_thread(self._resolve_ip, host)
            if not ip:
                errors.append(f"{host}: dns resolution failed")
                continue

            cancel_event = threading.Event()
            results = await asyncio.to_thread(
                scanner.scan,
                asset=host,
                ip=ip,
                ports=ports,
                timeout=self._config.timeout,
                protocol="tcp",
                cancel=cancel_event,
            )

            for result in results:
                port = int(result.get("port", 0))
                state = str(result.get("state", ""))
                service = str(result.get("service", ""))
                banner = str(result.get("banner", ""))
                is_open = state == "open"
                if is_open:
                    open_count += 1
                discovered.append({
                    "result_id": str(__import__("uuid").uuid4()),
                    "title": f"Port {port}/{result.get('protocol','tcp')} on {host}: {state}",
                    "description": f"{host}:{port} is {state} ({service})",
                    "target": host,
                    "endpoint": f"{host}:{port}",
                    "asset": host,
                    "severity": "info" if is_open else "low",
                    "confidence": "high" if is_open else "medium",
                    "confidence_score": self._config.confidence,
                    "source_engine": "ports",
                    "discovery_method": "port_scan",
                    "subdomain_source": "ports",
                    "port": port,
                    "protocol": str(result.get("protocol", "tcp")),
                    "state": state,
                    "service": service,
                    "banner": banner,
                    "ip": ip,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "raw_port_entry": result,
                })

        # Record findings + port observations.
        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record port results to DB: %s", exc)
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        duration_ms = (completed_at - started_at).total_seconds() * 1000
        status = "completed" if not errors else "partial"

        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=duration_ms,
            targets_scanned=len(targets),
            raw_results=discovered,
            errors=errors,
            metrics={
                "open_ports_found": open_count,
                "source_id": source_id,
            },
        )

    async def execute_stream(self, context: EngineExecutionContext):
        result = await self.execute(context)
        yield StreamResult(
            execution_id=result.execution_id,
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={"status": result.status, "targets_scanned": result.targets_scanned},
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

    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist port results as recon results + port observations."""
        from ...core.audit import AuditLog

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="ports",
            query=f"ports {','.join(targets)}",
            status="completed",
        )
        count = 0
        for item in results:
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=item.get("target", ""),
                confidence=item.get("confidence_score", 0.5),
                raw=item,
            )
            port = item.get("port")
            if port is not None:
                try:
                    self._db.record_port_observation(
                        program_id=program_id,
                        asset_value=item.get("target", ""),
                        ip=item.get("ip", ""),
                        port=int(port),
                        protocol=str(item.get("protocol", "tcp")),
                        state=str(item.get("state", "")),
                        service=str(item.get("service", "")),
                        banner=str(item.get("banner", "")),
                        source="ports",
                    )
                except TypeError:
                    # record_port_observation signature may differ; skip.
                    pass
            count += 1
        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )
        try:
            audit = AuditLog("reports/audit.jsonl")
            audit.write(
                "ports.completed",
                program_id=program_id,
                engine=self.engine_id,
                targets=targets,
                open_port_count=sum(1 for r in results if r.get("state") == "open"),
            )
        except Exception:
            pass
        return source_id
