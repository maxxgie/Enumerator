"""testssl.sh engine — TLS security testing."""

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.testssl")

_TESTSSL_BINARY_NAMES = ["testssl.sh", "testssl", "testssl.sh.exe"]


@dataclass
class TestsslEngineConfig:
    testssl_binary: str | None = None
    testssl_timeout_seconds: float = 600.0
    record_to_db: bool = True
    confidence: float = 0.85

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "TestsslEngineConfig":
        values = config.values or {}
        return cls(
            testssl_binary=values.get("testssl_binary"),
            testssl_timeout_seconds=float(values.get("testssl_timeout_seconds", 600.0)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.85)),
        )


class TestsslEngine(Engine):
    output_format = "text"

    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._config = TestsslEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._binary_path = None
        self._scan_logs = []

    async def install_check(self):
        self._binary_path = self._discover_binary()
        if self._binary_path is None:
            self._health.mark_unhealthy("testssl.sh binary not found")
            return False
        self._health.mark_healthy("testssl.sh binary found", binary=self._binary_path)
        return True

    async def configure(self, config):
        self.config = config
        self._config = TestsslEngineConfig.from_engine_config(config)
        if self._config.testssl_binary:
            self._binary_path = self._config.testssl_binary
        elif not self._binary_path:
            self._binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self):
        if not self._binary_path:
            self._binary_path = self._discover_binary()
        if not self._binary_path:
            raise RuntimeError("testssl.sh binary not found")
        self._health.mark_healthy("testssl.sh ready")

    async def health_check(self):
        if not self._binary_path:
            self._health.mark_unhealthy("testssl.sh not configured")
            return self._health
        self._health.mark_healthy("testssl.sh healthy")
        return self._health

    async def stop(self, timeout_seconds=30):
        self._health.mark_unhealthy("testssl.sh stopped")

    async def shutdown(self):
        await self.stop()
        self._health.mark_unhealthy("testssl.sh shut down", errors=[])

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
                errors=["testssl.sh not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered = []
        errors = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                results = await self._run_testssl(target)
                discovered.extend(results)
            except Exception as exc:
                logger.exception("testssl failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record testssl results to DB: %s", exc)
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
            metrics={"tls_issues_found": len(discovered), "source_id": source_id},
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
        explicit = self._config.testssl_binary
        if explicit and Path(str(explicit)).exists():
            return str(explicit)
        for name in _TESTSSL_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def _run_testssl(self, target):
        cmd = [self._binary_path, "--jsonfile", "-", target]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"testssl.sh binary not executable: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._config.testssl_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(f"testssl.sh timed out for {target}")

        results = []
        if stdout:
            try:
                data = json.loads(stdout.decode("utf-8", errors="replace"))
                if isinstance(data, list):
                    for entry in data:
                        results.append(self._normalize_entry(entry, target))
                elif isinstance(data, dict):
                    results.append(self._normalize_entry(data, target))
            except json.JSONDecodeError:
                for line in stdout.decode("utf-8", errors="replace").splitlines():
                    line = line.strip()
                    if line:
                        results.append(self._normalize_entry({"finding": line}, target))
        return results

    def _normalize_entry(self, entry, target):
        if isinstance(entry, str):
            entry = {"finding": entry}
        finding = str(entry.get("finding", entry.get("id", "tls_issue")))
        severity = str(entry.get("severity", "info")).lower()
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "info"
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"TLS: {finding}",
            "description": f"TLS security finding: {finding}",
            "target": target,
            "endpoint": target,
            "asset": target,
            "severity": severity,
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "testssl",
            "discovery_method": "tls_security_test",
            "finding": finding,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="testssl",
            query=f"testssl {','.join(targets)}",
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
        return f"<TestsslEngine {self.engine_id} binary={self._binary_path} status={self.status.value}>"
