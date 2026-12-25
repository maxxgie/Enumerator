"""puredns engine — DNS validation and wildcard filtering."""

from __future__ import annotations

import asyncio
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.puredns")

_PUREDNS_BINARY_NAMES = ["puredns", "puredns.exe"]


@dataclass
class PurednsEngineConfig:
    puredns_binary: str | None = None
    puredns_timeout_seconds: float = 300.0
    record_to_db: bool = True
    confidence: float = 0.85

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "PurednsEngineConfig":
        values = config.values or {}
        return cls(
            puredns_binary=values.get("puredns_binary"),
            puredns_timeout_seconds=float(values.get("puredns_timeout_seconds", 300.0)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.85)),
        )


class PurednsEngine(Engine):
    output_format = "text"

    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._config = PurednsEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._binary_path = None
        self._scan_logs = []

    async def install_check(self):
        self._binary_path = self._discover_binary()
        if self._binary_path is None:
            self._health.mark_unhealthy("puredns binary not found")
            return False
        self._health.mark_healthy("puredns binary found", binary=self._binary_path)
        return True

    async def configure(self, config):
        self.config = config
        self._config = PurednsEngineConfig.from_engine_config(config)
        if self._config.puredns_binary:
            self._binary_path = self._config.puredns_binary
        elif not self._binary_path:
            self._binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self):
        if not self._binary_path:
            self._binary_path = self._discover_binary()
        if not self._binary_path:
            raise RuntimeError("puredns binary not found")
        self._health.mark_healthy("puredns ready")

    async def health_check(self):
        if not self._binary_path:
            self._health.mark_unhealthy("puredns not configured")
            return self._health
        self._health.mark_healthy("puredns healthy")
        return self._health

    async def stop(self, timeout_seconds=30):
        self._health.mark_unhealthy("puredns stopped")

    async def shutdown(self):
        await self.stop()
        self._health.mark_unhealthy("puredns shut down", errors=[])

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
        if not self._binary_path:
            self._binary_path = self._discover_binary()
        if not self._binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["puredns not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered = []
        errors = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                results = await self._run_puredns(target)
                discovered.extend(results)
            except Exception as exc:
                logger.exception("puredns failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record puredns results to DB: %s", exc)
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
            metrics={"validated": len(discovered), "source_id": source_id},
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
        explicit = self._config.puredns_binary
        if explicit and Path(str(explicit)).exists():
            return str(explicit)
        for name in _PUREDNS_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def _run_puredns(self, target):
        cmd = [self._binary_path, "resolve", target]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"puredns binary not executable: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=target.encode()),
                timeout=self._config.puredns_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(f"puredns timed out for {target}")

        results = []
        if stdout:
            for line in stdout.decode("utf-8", errors="replace").splitlines():
                line = line.strip()
                if line:
                    results.append(self._normalize_entry(line, target))
        return results

    def _normalize_entry(self, name, target):
        host = str(name).strip().lower().rstrip(".")
        if not host:
            return None
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Validated DNS: {host}",
            "description": f"Validated DNS record for {host}",
            "target": host,
            "endpoint": host,
            "asset": host,
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "puredns",
            "discovery_method": "dns_validation",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="puredns",
            query=f"puredns {','.join(targets)}",
            status="completed",
        )
        count = 0
        for item in results:
            if item is None:
                continue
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
        return f"<PurednsEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
