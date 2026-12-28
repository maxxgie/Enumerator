"""dnsgen engine — domain combination generation for subdomain expansion."""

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.dnsgen")

_DNSGEN_BINARY_NAMES = [("dnsgen",)]


@dataclass
class DnsgenEngineConfig:
    dnsgen_binary: str | None = None
    dnsgen_timeout_seconds: float = 300.0
    record_to_db: bool = True
    confidence: float = 0.7

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "DnsgenEngineConfig":
        values = config.values or {}
        return cls(
            dnsgen_binary=values.get("dnsgen_binary"),
            dnsgen_timeout_seconds=float(values.get("dnsgen_timeout_seconds", 300.0)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.7)),
        )


class DnsgenEngine(Engine):
    output_format = "text"

    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._config = DnsgenEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._binary_path = None
        self._scan_logs = []

    async def install_check(self):
        self._binary_path = self._discover_binary()
        if self._resolve_binary() is None:
            self._health.mark_unhealthy("dnsgen binary not found")
            return False
        self._health.mark_healthy("dnsgen binary found", binary=self._resolve_binary())
        return True

    async def configure(self, config):
        self.config = config
        self._config = DnsgenEngineConfig.from_engine_config(config)
        if self._config.dnsgen_binary:
            self._binary_path = self._config.dnsgen_binary
        elif not self._resolve_binary():
            self._binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self):
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
            raise RuntimeError("dnsgen binary not found")
        self._health.mark_healthy("dnsgen ready")

    async def health_check(self):
        if not self._resolve_binary():
            self._health.mark_unhealthy("dnsgen not configured")
            return self._health
        self._health.mark_healthy("dnsgen healthy")
        return self._health

    async def stop(self, timeout_seconds=30):
        self._health.mark_unhealthy("dnsgen stopped")

    async def shutdown(self):
        await self.stop()
        self._health.mark_unhealthy("dnsgen shut down", errors=[])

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
                errors=["dnsgen not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered = []
        errors = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                results = await self._run_dnsgen(target)
                discovered.extend(results)
            except Exception as exc:
                logger.exception("dnsgen failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record dnsgen results to DB: %s", exc)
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
            metrics={"combinations_found": len(discovered), "source_id": source_id},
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
        explicit = self._config.dnsgen_binary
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
        for name in _DNSGEN_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def _run_dnsgen(self, target):
        cmd = [self._resolve_binary(), "-"]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"dnsgen binary not executable: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=target.encode()),
                timeout=self._config.dnsgen_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(f"dnsgen timed out for {target}")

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
            "title": f"Domain combination: {host}",
            "description": f"Generated domain combination for {host}",
            "target": host,
            "endpoint": host,
            "asset": host,
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "source_engine": "dnsgen",
            "discovery_method": "domain_combination",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="dnsgen",
            query=f"dnsgen {','.join(targets)}",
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
        return f"<DnsgenEngine {self.engine_id} binary={self._resolve_binary()} status={self.status.value}>"
