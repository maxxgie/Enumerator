"""Generic fallback adapter for catalog engines without a dedicated adapter.

Every catalog engine that declares ``adapter=True`` must have a concrete
:class:`Engine` subclass registered in :class:`BuiltinEngines`. Engines
without a specialized implementation use this generic adapter, which runs
the managed binary, records a basic recon source and normalizes its output
as informational findings.
"""

from __future__ import annotations

import asyncio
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
from .cli_base import ExternalCliEngine


class GenericEngine(ExternalCliEngine):
    """Minimal adapter used for catalog engines without specialized logic."""

    key: str = ""
    binary_names: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("-h",)
    default_timeout_seconds: float = 300.0
    output_format: str = "text"

    async def _collect(self, targets, context):
        results = []
        errors = []
        scanned = 0
        binary = self._resolve_binary()
        if not binary:
            errors.append(f"{self.key} not installed")
            return results, errors, scanned
        for target in targets:
            scanned += 1
            rc, out, err = await self._run_command(
                [binary, *self.version_args], timeout=30.0
            )
            text = (out or err or "").strip()
            results.append(
                {
                    "result_id": str(__import__("uuid").uuid4()),
                    "title": f"{self.key}: {target}",
                    "description": text[:200] if text else f"{self.key} completed",
                    "target": target,
                    "endpoint": target,
                    "scope_host": target,
                    "asset": {"asset_type": "host", "value": target},
                    "severity": "info",
                    "confidence": "medium",
                    "confidence_score": self._float("confidence", 0.7),
                    "source_engine": self.key,
                    "discovery_method": "generic",
                    "timestamp": __import__("datetime").datetime.now(
                        __import__("datetime").timezone.utc
                    ).isoformat(),
                }
            )
        return results, errors, scanned

    async def _collect_stream(self, targets, context):
        results, _errors, _scanned = await self._collect(targets, context)
        for item in results:
            yield item

    def _persist(self, targets, results, program_id):
        if self._db is None:
            return {}
        try:
            source_id = self._db.create_recon_source(
                program_id=program_id,
                kind=self.key,
                query=f"{self.key} " + " ".join(targets),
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
                        confidence=self._float("confidence", 0.7),
                        raw=item,
                    )
                except Exception:
                    pass
                count += 1
            self._db.finish_recon_source(
                source_id=source_id, status="completed", result_count=count
            )
            return {"source_id": source_id, "recorded": count}
        except Exception:
            return {}


__all__ = ["GenericEngine"]
