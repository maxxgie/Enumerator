"""tlsx engine — TLS certificate and cipher intelligence.

tlsx extracts TLS certificates, SANs, cipher info, and fingerprints from
discovered hosts. Enumerator orchestrates tlsx — it detects/installs it,
feeds it verified hosts, collects its JSON output, translates results into
normalized Enumerator data structures, and records them into the
intelligence layer and database.

tlsx is never modified or replaced. All TLS logic runs inside tlsx itself.
"""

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.tlsx")

# Default tlsx binary names / common install locations.
_TLSX_BINARY_NAMES = ["tlsx", "tlsx.exe"]
_TLSX_COMMON_LOCATIONS = [
    "/usr/local/bin/tlsx",
    "/usr/bin/tlsx",
    str(Path.home() / "go" / "bin" / "tlsx"),
]


@dataclass
class TlsxEngineConfig:
    tlsx_binary: str | None = None
    tlsx_timeout_seconds: float = 30.0
    tlsx_json: bool = True
    tlsx_silent: bool = True
    record_to_db: bool = True
    confidence: float = 0.85

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> "TlsxEngineConfig":
        values = config.values or {}
        return cls(
            tlsx_binary=values.get("tlsx_binary"),
            tlsx_timeout_seconds=float(
                values.get("tlsx_timeout_seconds", 30.0)
            ),
            tlsx_json=bool(values.get("tlsx_json", True)),
            tlsx_silent=bool(values.get("tlsx_silent", True)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.85)),
        )


class TlsxEngine(Engine):
    output_format = "jsonl"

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
        self._config = TlsxEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._tlsx_binary_path: str | None = None
        self._process = None
        self._scan_logs: list[str] = []

    async def install_check(self) -> bool:
        self._tlsx_binary_path = self._discover_binary()
        if self._tlsx_binary_path is None:
            self._health.mark_unhealthy("tlsx binary not found")
            return False
        self._health.mark_healthy("tlsx binary found", binary=self._tlsx_binary_path)
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._config = TlsxEngineConfig.from_engine_config(config)
        if self._config.tlsx_binary:
            self._tlsx_binary_path = self._config.tlsx_binary
        elif not self._tlsx_binary_path:
            self._tlsx_binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        if not self._tlsx_binary_path:
            self._tlsx_binary_path = self._discover_binary()
        if not self._tlsx_binary_path:
            raise RuntimeError("tlsx binary not found; run install_check first")
        self._health.mark_healthy("tlsx ready")

    async def health_check(self) -> EngineHealth:
        if not self._tlsx_binary_path:
            self._health.mark_unhealthy("tlsx not configured")
            return self._health
        self._health.mark_healthy("tlsx healthy")
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(), timeout=timeout_seconds)
            except TimeoutError:
                try:
                    self._process.kill()
                except Exception:
                    pass
            except Exception:
                pass
            self._process = None
        self._health.mark_unhealthy("tlsx stopped")

    async def shutdown(self) -> None:
        await self.stop()
        self._health.mark_unhealthy("tlsx shut down", errors=[])

    async def execute(self, context: EngineExecutionContext) -> EngineExecutionResult:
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
        if not self._tlsx_binary_path:
            self._tlsx_binary_path = self._discover_binary()
        if not self._tlsx_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["tlsx not installed"],
            )

        program_id = context.program_id or self._program_id
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                target_results = await self._run_tlsx(target)
                discovered.extend(target_results)
            except Exception as exc:
                logger.exception("tlsx scan failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        source_id = None
        if self._db is not None and program_id is not None and discovered:
            try:
                source_id = await self._record_to_database(targets, discovered, program_id)
            except Exception as exc:
                logger.warning("failed to record tlsx results to DB: %s", exc)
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
            metrics={"certificates_found": len(discovered), "source_id": source_id},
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
            for idx, err in enumerate(result.errors, start=len(result.raw_results or []) + 1):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="log",
                    data={"error": err},
                )

    def _discover_binary(self) -> str | None:
        explicit = self._config.tlsx_binary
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
        for name in _TLSX_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found
        return None

    async def _run_tlsx(self, target: str) -> list[dict[str, Any]]:
        cmd = [self._tlsx_binary_path]
        if self._config.tlsx_json:
            cmd.append("-json")
        if self._config.tlsx_silent:
            cmd.append("-silent")
        cmd.extend(["-host", target])

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(f"tlsx binary not executable: {exc}") from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._config.tlsx_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(f"tlsx timed out for {target}")

        results: list[dict[str, Any]] = []
        if stdout:
            for entry in self._run_parser(stdout.decode("utf-8", errors="replace")):
                results.append(self._normalize_entry(entry, target))
        return results

    def _normalize_entry(self, entry: dict[str, Any], target: str) -> dict[str, Any]:
        host = str(entry.get("host", target) or target).strip().lower().rstrip(".")
        sans = entry.get("sans") or entry.get("subject_an") or []
        if isinstance(sans, str):
            sans = [sans]
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"TLS certificate: {host}",
            "description": f"TLS certificate for {host}",
            "target": host,
            "endpoint": host,
            "asset": host,
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "tlsx",
            "discovery_method": "tls_certificate",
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
            "raw_tlsx_entry": entry,
        }

    async def _record_to_database(self, targets, results, program_id):
        if self._db is None:
            return None
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="tlsx",
            query=f"tlsx {','.join(targets)}",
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

    def get_logs(self) -> list[str]:
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    def __repr__(self) -> str:
        return f"<TlsxEngine {self.engine_id} binary={self._tlsx_binary_path} status={self.status.value}>"
