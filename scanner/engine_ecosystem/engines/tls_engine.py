"""TLS engine — uses tlsx for certificate extraction and TLS intelligence.

Replaces the previous stdlib ssl probe with tlsx (certificate extraction,
SAN discovery, issuer detection, TLS versions, cipher info, fingerprints)
and certificate transparency intelligence.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ...core.db import Database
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.tls")

# Try to import tlsx engine for delegation.
try:
    from .tlsx_engine import TlsxEngine, TlsxEngineConfig
except Exception:
    TlsxEngine = None  # type: ignore[assignment,misc]
    TlsxEngineConfig = None  # type: ignore[assignment,misc]


@dataclass
class TlsEngineConfig:
    """Configuration for the TLS engine."""

    record_to_db: bool = True
    confidence: float = 0.7
    timeout: float = 10.0
    max_candidates: int = 50
    tlsx_binary: str | None = None

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "TlsEngineConfig":
        values = config.values or {}
        return cls(
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.7)),
            timeout=float(values.get("tls_timeout_seconds", values.get("tls_timeout", 10.0))),
            max_candidates=int(values.get("tls_max_candidates", 50)),
            tlsx_binary=values.get("tlsx_binary"),
        )


class TlsEngine(Engine):
    """TLS intelligence engine — delegates to tlsx for certificate extraction."""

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
        self._config = TlsEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._health = EngineHealth(status=EngineStatus.UNHEALTHY)
        self._tlsx_binary: str | None = self._config.tlsx_binary

    async def install_check(self) -> bool:
        self._health.mark_healthy("TLS engine ready")
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = TlsEngineConfig.from_engine_config(config)
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        self._health.mark_healthy("TLS engine ready")

    async def health_check(self) -> EngineHealth:
        self._health.mark_healthy("TLS engine healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        self._health.mark_unhealthy("TLS engine stopped")

    async def shutdown(self) -> None:
        await self.stop()

    def _probe(self, host: str) -> bool:
        """Fallback stdlib TLS probe (used when tlsx is unavailable)."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=self._config.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host):
                    return True
        except Exception:
            return False

    async def _run_tlsx(self, host: str) -> list[dict[str, Any]]:
        """Run tlsx against a single host and return normalized results."""
        import shutil

        binary = self._tlsx_binary
        if not binary:
            for name in ("tlsx", "tlsx.exe"):
                found = shutil.which(name)
                if found:
                    binary = found
                    break
        if not binary:
            # Fall back to stdlib probe.
            ok = await asyncio.to_thread(self._probe, host)
            if ok:
                return [self._normalize_probe_result(host)]
            return []

        cmd = [binary, "-json", "-silent", "-host", host]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            ok = await asyncio.to_thread(self._probe, host)
            if ok:
                return [self._normalize_probe_result(host)]
            return []

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._config.timeout,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return []

        results: list[dict[str, Any]] = []
        if stdout:
            import json

            for line in stdout.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                results.append(self._normalize_tlsx_entry(entry, host))
        if not results:
            ok = await asyncio.to_thread(self._probe, host)
            if ok:
                results.append(self._normalize_probe_result(host))
        return results

    def _normalize_tlsx_entry(self, entry: dict[str, Any], host: str) -> dict[str, Any]:
        import uuid

        h = str(entry.get("host", host) or host).strip().lower().rstrip(".")
        sans = entry.get("sans") or entry.get("subject_an") or []
        if isinstance(sans, str):
            sans = [sans]
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"TLS certificate: {h}",
            "description": f"TLS certificate for {h}",
            "target": h,
            "endpoint": f"https://{h}",
            "asset": h,
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "tls",
            "discovery_method": "tls_certificate",
            "subdomain_source": "tls",
            "port": entry.get("port", 443),
            "protocol": "tls",
            "certificate": entry.get("certificate", {}),
            "issuer": entry.get("issuer", ""),
            "subject": entry.get("subject", ""),
            "sans": sans,
            "expiry": entry.get("not_after", entry.get("expiry", "")),
            "tls_version": entry.get("tls_version", ""),
            "cipher": entry.get("cipher", ""),
            "fingerprint": entry.get("fingerprint", ""),
            "timestamp": datetime.now(UTC).isoformat(),
            "raw_tls_entry": entry,
        }

    def _normalize_probe_result(self, host: str) -> dict[str, Any]:
        import uuid

        return {
            "result_id": str(uuid.uuid4()),
            "title": f"TLS host: {host}",
            "description": f"{host} supports TLS on port 443",
            "target": host,
            "endpoint": f"https://{host}",
            "asset": host,
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "source_engine": "tls",
            "discovery_method": "tls_sni_probe",
            "subdomain_source": "tls_sni",
            "port": 443,
            "protocol": "tls",
            "timestamp": datetime.now(UTC).isoformat(),
            "raw_tls_entry": {"host": host, "port": 443, "tls": True},
        }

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

        candidates = [
            h.strip().lower().rstrip(".")
            for h in targets
            if h and h.strip()
        ][: self._config.max_candidates]

        if scope_rules:
            from ...core.scope import ProgramScope

            scope = ProgramScope.from_rules(scope_rules)
            candidates = [h for h in candidates if scope.is_in_scope(h)]

        for host in candidates:
            try:
                results = await self._run_tlsx(host)
                discovered.extend(results)
            except Exception as exc:
                logger.exception("tls scan failed for %s: %s", host, exc)
                errors.append(f"{host}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record TLS results to DB: %s", exc)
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
            targets_scanned=len(candidates),
            raw_results=discovered,
            errors=errors,
            metrics={
                "tls_hosts_found": len(discovered),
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
        """Persist TLS results as recon results."""
        from ...core.audit import AuditLog

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="tls_sni",
            query=f"tls_sni {','.join(targets)}",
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
            self._db.record_intel(
                program_id=program_id,
                asset_value=item.get("target", ""),
                kind="recon",
                source="tls_sni",
                confidence=int(self._config.confidence * 100),
                data={"port": item.get("port", 443), "protocol": "tls"},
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
                "tls.completed",
                program_id=program_id,
                engine=self.engine_id,
                targets=targets,
                tls_host_count=count,
            )
        except Exception:
            pass
        return source_id
