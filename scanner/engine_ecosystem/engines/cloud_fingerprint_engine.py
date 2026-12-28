"""Cloud fingerprinting engine — detect cloud providers and services."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ...core.db import Database
from ..contracts import (
    Engine,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    StreamResult,
)

logger = logging.getLogger("enumerator.engine_ecosystem.engines.cloud_fingerprint")

_CLOUD_FP_BINARY_NAMES = ["cloud-fingerprint", "cloudfingerprint", "cloud_fp"]


@dataclass
class CloudFingerprintEngineConfig:
    cloud_fp_binary: str | None = None
    cloud_fp_timeout_seconds: float = 300.0
    record_to_db: bool = True
    confidence: float = 0.8

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "CloudFingerprintEngineConfig":
        values = config.values or {}
        return cls(
            cloud_fp_binary=values.get("cloud_fp_binary"),
            cloud_fp_timeout_seconds=float(values.get("cloud_fp_timeout_seconds", 300.0)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.8)),
        )


class CloudFingerprintEngine(Engine):
    output_format = "jsonl"

    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._config = CloudFingerprintEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._binary_path = None
        self._scan_logs = []

    async def install_check(self):
        self._binary_path = self._discover_binary()
        if self._resolve_binary() is None:
            self._health.mark_unhealthy("cloud fingerprint binary not found")
            return False
        self._health.mark_healthy("cloud fingerprint binary found", binary=self._resolve_binary())
        return True

    async def configure(self, config):
        self.config = config
        self._config = CloudFingerprintEngineConfig.from_engine_config(config)
        if self._config.cloud_fp_binary:
            self._binary_path = self._config.cloud_fp_binary
        elif not self._resolve_binary():
            self._binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self):
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
            raise RuntimeError("cloud fingerprint binary not found")
        self._health.mark_healthy("cloud fingerprint ready")

    async def health_check(self):
        if not self._resolve_binary():
            self._health.mark_unhealthy("cloud fingerprint not configured")
            return self._health
        self._health.mark_healthy("cloud fingerprint healthy")
        return self._health

    async def stop(self, timeout_seconds=30):
        self._health.mark_unhealthy("cloud fingerprint stopped")

    async def shutdown(self):
        await self.stop()
        self._health.mark_unhealthy("cloud fingerprint shut down", errors=[])

    async def execute(self, context):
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
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["cloud fingerprint not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered = []
        errors = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                results = await self._run_cloud_fp(target)
                discovered.extend(results)
            except Exception as exc:
                logger.exception("cloud fingerprint failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record cloud fingerprint results to DB: %s", exc)
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        status = "completed" if not errors else "partial"
        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=(completed_at - started_at).total_seconds() * 1000,
            targets_scanned=targets_scanned,
            raw_results=discovered,
            errors=errors,
            metrics={"cloud_services_found": len(discovered), "source_id": source_id},
        )

    async def execute_stream(self, context):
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

    def _discover_binary(self):
        explicit = self._config.cloud_fp_binary
        if explicit and Path(str(explicit)).exists():
            return str(explicit)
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
        for name in _CLOUD_FP_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def _run_cloud_fp(self, target):
        cmd = [self._resolve_binary()]
        if True:
            cmd.append("-json")
        cmd.extend(["-target", target])
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"cloud fingerprint binary not executable: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._config.cloud_fp_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(f"cloud fingerprint timed out for {target}")

        results = []
        if stdout:
            for entry in self._run_parser(stdout.decode("utf-8", errors="replace")):
                results.append(self._normalize_entry(entry, target))
        return results

    def _normalize_entry(self, entry, target):
        if isinstance(entry, str):
            entry = {"provider": entry}
        host = str(entry.get("host", target) or target).strip().lower().rstrip(".")
        provider = str(entry.get("provider", "unknown"))
        service = str(entry.get("service", "unknown"))
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Cloud: {provider} {service} on {host}",
            "description": f"Cloud service detected: {provider}/{service}",
            "target": host,
            "endpoint": host,
            "asset": host,
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "source_engine": "cloud_fingerprint",
            "discovery_method": "cloud_fingerprint",
            "provider": provider,
            "service": service,
            "evidence": entry.get("evidence", []),
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="cloud_fingerprint",
            query=f"cloud_fp {','.join(targets)}",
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
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        return source_id

    def get_logs(self):
        return list(self._scan_logs)

    def __repr__(self):
        return f"<CloudFingerprintEngine {self.engine_id} binary={self._resolve_binary()} status={self.status.value}>"
