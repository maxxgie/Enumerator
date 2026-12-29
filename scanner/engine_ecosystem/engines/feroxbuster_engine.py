"""Feroxbuster engine adapter — content discovery.

Specialized adapter (replaces the generic fallback) for the Feroxbuster engine.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.feroxbuster")

_BINARY_NAMES = ["feroxbuster"]


class FeroxbusterEngine(Engine):
    def __init__(self, descriptor, config=None, *, db=None, program_id=None):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._db = db
        self._program_id = program_id
        self._binary_path = None
        self._scan_logs = []
        self._values = dict((self.config.values or {}))

    def _value(self, name, default=None):
        return self._values.get(name, default)

    def _float(self, name, default=0.0):
        try:
            return float(self._values.get(name, default))
        except (TypeError, ValueError):
            return default

    async def install_check(self):
        self._binary_path = self._discover_binary()
        if self._resolve_binary() is None:
            if self._health is not None:
                self._health.mark_unhealthy("feroxbuster binary not found")
            return False
        if self._health is not None:
            self._health.mark_healthy("feroxbuster binary found", binary=self._resolve_binary())
        return True

    async def configure(self, config):
        self.config = config
        self._values = dict(config.values or {})
        self._health.mark_healthy("Configured") if self._health else None

    async def start(self):
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
            raise RuntimeError("feroxbuster binary not found")
        if self._health:
            self._health.mark_healthy("feroxbuster ready")

    async def health_check(self):
        if not self._resolve_binary():
            if self._health:
                self._health.mark_unhealthy("feroxbuster not configured")
            return self._health
        if self._health:
            self._health.mark_healthy("feroxbuster healthy")
        return self._health

    async def stop(self, timeout_seconds=30):
        if self._health:
            self._health.mark_unhealthy("feroxbuster stopped")

    async def shutdown(self):
        await self.stop()
        if self._health:
            self._health.mark_unhealthy("feroxbuster shut down", errors=[])

    async def execute(self, context):
        started_at = datetime.now(UTC)
        targets = [str(t).strip() for t in (context.targets or []) if str(t or "").strip()]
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
                errors=["feroxbuster not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered = []
        errors = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                results = await self._run_feroxbuster(target)
                discovered.extend(results or [])
            except Exception as exc:
                logger.exception("feroxbuster failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record feroxbuster results to DB: %s", exc)
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        status = "completed" if not errors else ("partial" if discovered else "failed")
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
            metrics={"results": len(discovered), "source_id": source_id},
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
        explicit = self._values.get("feroxbuster_binary")
        if explicit:
            from pathlib import Path
            if Path(str(explicit)).exists():
                return str(explicit)
        for name in _BINARY_NAMES:
            import shutil
            found = shutil.which(name)
            if found:
                return found
        return None

    def _resolve_binary(self):
        if self._binary_path:
            return self._binary_path
        return self._discover_binary()

    async def _run_feroxbuster(self, target):
        binary = self._resolve_binary()
        if not binary:
            raise RuntimeError("feroxbuster not installed")
        import asyncio
        proc = await asyncio.create_subprocess_exec(
            binary, str(target),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self._float("feroxbuster_timeout_seconds", 300.0)
            )
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            raise
        results = []
        text = (stdout or b"").decode("utf-8", errors="replace")
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            results.append({
                "result_id": str(__import__("uuid").uuid4()),
                "title": f"Feroxbuster: {target}",
                "description": line[:200],
                "target": target,
                "endpoint": target,
                "scope_host": target,
                "asset": {"asset_type": "host", "value": target},
                "severity": "info",
                "confidence": "medium",
                "confidence_score": self._float("confidence", 0.75),
                "source_engine": "feroxbuster",
                "discovery_method": "content_discovery",
                "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            })
        if not results:
            results.append({
                "result_id": str(__import__("uuid").uuid4()),
                "title": f"Feroxbuster: {target}",
                "description": "Feroxbuster completed",
                "target": target,
                "endpoint": target,
                "scope_host": target,
                "asset": {"asset_type": "host", "value": target},
                "severity": "info",
                "confidence": "medium",
                "confidence_score": self._float("confidence", 0.75),
                "source_engine": "feroxbuster",
                "discovery_method": "content_discovery",
                "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            })
        return results

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="feroxbuster",
            query=f"feroxbuster " + " ".join(targets),
            status="completed",
        )
        count = 0
        for item in results:
            host = str(item.get("target") or "").strip().lower().rstrip(".")
            if not host:
                continue
            try:
                self._db.record_recon_result(
                    source_id=source_id,
                    asset_value=host,
                    confidence=self._float("confidence", 0.75),
                    raw=item,
                )
            except Exception:
                pass
            count += 1
        self._db.finish_recon_source(source_id=source_id, status="completed", result_count=count)
        return source_id
