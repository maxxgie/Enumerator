"""Cloud/CDN asset engine — detects discovered hosts on cloud/CDN infrastructure.

Uses ``classify_ip`` (heuristic CIDR matching) to flag hosts whose DNS
records resolve to cloud/CDN providers. No external binary required.
"""

from __future__ import annotations

import asyncio
import json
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.cloud")


@dataclass
class CloudEngineConfig:
    """Configuration for the cloud engine."""

    record_to_db: bool = True
    confidence: float = 0.75
    limit_dns: int = 100

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> CloudEngineConfig:
        values = config.values or {}
        return cls(
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.75)),
            limit_dns=int(values.get("recon_cloud_limit_dns", 100)),
        )


class CloudEngine(Engine):
    """Detects discovered hosts on cloud/CDN infrastructure.

    Reads DNS A/AAAA records for known subdomains from the database,
    classifies each IP for cloud/CDN, and records hosts that resolve to
    cloud/CDN providers as recon results.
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
        self._config = CloudEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._health = EngineHealth(status=EngineStatus.UNHEALTHY)

    async def install_check(self) -> bool:
        self._health.mark_healthy("Cloud engine ready (no binary)")
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = CloudEngineConfig.from_engine_config(config)
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        self._health.mark_healthy("Cloud engine ready")

    async def health_check(self) -> EngineHealth:
        self._health.mark_healthy("Cloud engine healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        self._health.mark_unhealthy("stopped")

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

    async def _run_cloud_fingerprint(self, host: str) -> list[dict[str, Any]]:
        """Run cloud-fingerprint binary against a host."""
        import shutil
        from pathlib import Path

        binary = None
        for name in ("cloud-fingerprint", "cloudfingerprint", "cloud_fp"):
            found = shutil.which(name)
            if found:
                binary = found
                break
        if not binary:
            return []

        cmd = [binary, "-json", "-target", host]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return []

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=120,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return []

        results: list[dict[str, Any]] = []
        if stdout:
            for line in stdout.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    provider = str(entry.get("provider", "unknown"))
                    service = str(entry.get("service", "unknown"))
                    cloud_or_cdn = provider if provider != "unknown" else service
                    ips = await asyncio.to_thread(self._resolve_dns, host)
                    ip = ips[0] if ips else ""
                    results.append({
                        "result_id": str(__import__("uuid").uuid4()),
                        "title": f"Cloud/CDN host: {host} ({cloud_or_cdn})",
                        "description": f"{host} resolves to {cloud_or_cdn} ({ip})",
                        "target": host,
                        "endpoint": host,
                        "asset": host,
                        "severity": "info",
                        "confidence": "medium",
                        "confidence_score": self._config.confidence,
                        "source_engine": "cloud",
                        "discovery_method": "cloud_cdn_detection",
                        "subdomain_source": "cloud_fingerprint",
                        "ip": ip,
                        "cloud": cloud_or_cdn,
                        "timestamp": datetime.now(UTC).isoformat(),
                        "raw_cloud_entry": {
                            "host": host,
                            "ip": ip,
                            "cloud": cloud_or_cdn,
                            "info": entry,
                        },
                    })
                except json.JSONDecodeError:
                    continue
        return results

    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        started_at = datetime.now(UTC)
        targets = context.targets or []
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []

        program_id = context.program_id or self._program_id
        if self._db is not None and program_id is not None:
            # Read discovered subdomains from the database when no explicit
            # targets are provided.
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
                cf_results = await self._run_cloud_fingerprint(host)
            except Exception as exc:
                cf_results = []
                logger.debug("cloud_fingerprint unavailable for %s: %s", host, exc)
            if cf_results:
                discovered.extend(cf_results)
                continue
            # Fallback to classify_ip when cloud_fingerprint unavailable
            try:
                ips = await asyncio.to_thread(self._resolve_dns, host)
            except Exception as exc:
                errors.append(f"{host}: dns: {exc}")
                continue
            for ip in ips:
                info = classify_ip(ip)
                cloud_or_cdn = info.get("cloud") or info.get("cdn")
                if not cloud_or_cdn:
                    continue
                discovered.append({
                    "result_id": str(__import__("uuid").uuid4()),
                    "title": f"Cloud/CDN host: {host} ({cloud_or_cdn})",
                    "description": f"{host} resolves to {cloud_or_cdn} ({ip})",
                    "target": host,
                    "endpoint": host,
                    "asset": host,
                    "severity": "info",
                    "confidence": "medium",
                    "confidence_score": self._config.confidence,
                    "source_engine": "cloud",
                    "discovery_method": "cloud_cdn_detection",
                    "subdomain_source": "cloud",
                    "ip": ip,
                    "cloud": cloud_or_cdn,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "raw_cloud_entry": {
                        "host": host,
                        "ip": ip,
                        "cloud": cloud_or_cdn,
                        "info": info,
                    },
                })

        # Record findings.
        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record cloud results to DB: %s", exc)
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
                "cloud_hosts_found": len(discovered),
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
        """Persist cloud results as recon results."""
        from ...core.audit import AuditLog

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="cloud",
            query=f"cloud {','.join(targets)}",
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
            cloud = item.get("cloud", "")
            cdn = item.get("cloud", "")
            self._db.upsert_ip(
                ip,
                asn="",
                org="",
                cloud=cloud,
                cdn=cdn,
                country="",
                source="cloud",
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=item.get("target", ""),
                kind="recon",
                source="cloud",
                confidence=int(self._config.confidence * 100),
                data={
                    "ip": item.get("ip", ""),
                    "cloud": item.get("cloud") or item.get("cdn", ""),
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
                "cloud.completed",
                program_id=program_id,
                engine=self.engine_id,
                targets=targets,
                cloud_host_count=count,
            )
        except Exception:
            pass
        return source_id
