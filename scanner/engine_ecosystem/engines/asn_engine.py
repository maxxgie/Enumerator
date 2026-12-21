"""ASN mapping engine — maps discovered subdomains to IP/ASN/Org data.

Reads DNS A/AAAA records from the database, classifies each IP via
``classify_ip``, and records IP assets and recon results.
No external binary required.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
from ...platform.infra.infrastructure import classify_ip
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.asn")


@dataclass
class AsnEngineConfig:
    """Configuration for the ASN engine."""

    record_to_db: bool = True
    confidence: float = 0.8
    limit_dns: int = 100

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> AsnEngineConfig:
        values = config.values or {}
        return cls(
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.8)),
            limit_dns=int(values.get("recon_asn_limit_dns", 100)),
        )


class AsnEngine(Engine):
    """Maps discovered subdomains to IP/ASN/Org data."""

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
        self._config = AsnEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._health = EngineHealth(status=EngineStatus.UNHEALTHY)

    async def install_check(self) -> bool:
        self._health.mark_healthy("ASN engine ready (no binary)")
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = AsnEngineConfig.from_engine_config(config)
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        self._health.mark_healthy("ASN engine ready")

    async def health_check(self) -> EngineHealth:
        self._health.mark_healthy("ASN engine healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        self._health.mark_unhealthy("ASN engine stopped")

    async def shutdown(self) -> None:
        await self.stop()

    def _resolve_dns(self, host: str) -> list[str]:
        ips: set[str] = set()
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            for info in infos:
                addr = info[4][0]
                if ":" not in addr:
                    ips.add(addr)
        except OSError:
            pass
        return sorted(ips)

    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        started_at = datetime.now(UTC)
        targets = context.targets or []
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []

        program_id = context.program_id or self._program_id
        if self._db is not None and program_id is not None:
            if not targets:
                targets = [
                    str(t.get("value", ""))
                    for t in self._db.list_targets(program_id, type_="subdomain")
                    if t.get("value")
                ]

        scope_rules = context.scope if isinstance(context.scope, list) else None

        for host in targets:
            host = host.strip().lower().rstrip(".")
            if not host:
                continue
            if scope_rules:
                from ...core.scope import ProgramScope

                scope = ProgramScope.from_rules(scope_rules)
                if not scope.is_in_scope(host):
                    continue
            try:
                ips = await asyncio.to_thread(self._resolve_dns, host)
            except Exception as exc:
                errors.append(f"{host}: dns: {exc}")
                continue
            for ip in ips:
                info = classify_ip(ip)
                discovered.append({
                    "result_id": str(__import__("uuid").uuid4()),
                    "title": f"ASN mapping: {host} -> {ip}",
                    "description": f"{host} resolves to {ip} (ASN={info.get('asn','')}, org={info.get('org','')})",
                    "target": host,
                    "endpoint": host,
                    "asset": host,
                    "severity": "info",
                    "confidence": "medium",
                    "confidence_score": self._config.confidence,
                    "source_engine": "asn",
                    "discovery_method": "asn_mapping",
                    "subdomain_source": "asn",
                    "ip": ip,
                    "asn": info.get("asn", ""),
                    "org": info.get("org", ""),
                    "cloud": info.get("cloud", ""),
                    "cdn": info.get("cdn", ""),
                    "timestamp": datetime.now(UTC).isoformat(),
                    "raw_asn_entry": {
                        "host": host,
                        "ip": ip,
                        "info": info,
                    },
                })

        # Record findings + IP assets.
        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record ASN results to DB: %s", exc)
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
                "asn_mappings_found": len(discovered),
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
        """Persist ASN results as recon results + IP assets."""
        from ...core.audit import AuditLog

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="asn",
            query=f"asn {','.join(targets)}",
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
            ip = item.get("ip", "")
            self._db.upsert_ip(
                ip,
                asn=item.get("asn", ""),
                org=item.get("org", ""),
                cloud=item.get("cloud", ""),
                cdn=item.get("cdn", ""),
                country="",
                source="asn",
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=item.get("target", ""),
                kind="recon",
                source="asn",
                confidence=int(self._config.confidence * 100),
                data={
                    "ip": ip,
                    "asn": item.get("asn", ""),
                    "org": item.get("org", ""),
                    "cloud": item.get("cloud", ""),
                    "cdn": item.get("cdn", ""),
                },
            )
            count += 1
        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )
        try:
            audit = AuditLog("reports/audit.jsonl")
            audit.write(
                "asn.completed",
                program_id=program_id,
                engine=self.engine_id,
                targets=targets,
                asn_mapping_count=count,
            )
        except Exception:
            pass
        return source_id
