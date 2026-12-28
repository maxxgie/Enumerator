"""dnsx engine — concrete Engine contract implementation.

dnsx performs fast DNS resolution and record enumeration. Enumerator
orchestrates dnsx — it detects/installs it, feeds it targets (subdomains
discovered by Subfinder), collects its JSON output, translates results into
normalized Enumerator data structures, and records them into the intelligence
layer and database.

dnsx is never modified or replaced. All discovery logic runs inside dnsx
itself. This module only:

  * detects an installed dnsx binary (or documents how to install it)
  * runs dnsx as a short-lived CLI process against a target
  * parses dnsx's JSON output into normalized asset dicts
  * records results into the Enumerator database when a Database handle is
    provided
  * exposes results through the intelligence layer for downstream engines

All external-process and network failures are contained so a dnsx problem
never crashes Enumerator.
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.dnsx")

# Default dnsx binary names / common install locations.
_DNSX_BINARY_NAMES = ["dnsx", "dnsx.exe"]
_DNSX_COMMON_LOCATIONS = [
    "/usr/local/bin/dnsx",
    "/usr/bin/dnsx",
    "/opt/dnsx/dnsx",
    str(Path.home() / "go" / "bin" / "dnsx"),
    "C:\\Program Files\\dnsx\\dnsx.exe",
    "C:\\Program Files (x86)\\dnsx\\dnsx.exe",
]

# Default dnsx configuration.
_DEFAULT_DNSX_TIMEOUT = 30.0
_DEFAULT_DNSX_RETRIES = 2
_DEFAULT_DNSX_RATE_LIMIT = 200


@dataclass
class DnsxEngineConfig:
    """Configuration for the dnsx engine."""

    dnsx_binary: str | None = None
    dnsx_timeout_seconds: float = _DEFAULT_DNSX_TIMEOUT
    dnsx_retries: int = _DEFAULT_DNSX_RETRIES
    dnsx_rate_limit: int = _DEFAULT_DNSX_RATE_LIMIT
    dnsx_resolvers: str | None = None
    dnsx_a: bool = True
    dnsx_aaaa: bool = False
    dnsx_cname: bool = False
    dnsx_mx: bool = False
    dnsx_txt: bool = False
    dnsx_ns: bool = False
    dnsx_json: bool = True
    dnsx_silent: bool = True
    record_to_db: bool = True
    confidence: float = 0.85

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> DnsxEngineConfig:
        values = config.values or {}
        return cls(
            dnsx_binary=values.get("dnsx_binary"),
            dnsx_timeout_seconds=float(
                values.get("dnsx_timeout_seconds", _DEFAULT_DNSX_TIMEOUT)
            ),
            dnsx_retries=int(values.get("dnsx_retries", _DEFAULT_DNSX_RETRIES)),
            dnsx_rate_limit=int(
                values.get("dnsx_rate_limit", _DEFAULT_DNSX_RATE_LIMIT)
            ),
            dnsx_resolvers=values.get("dnsx_resolvers"),
            dnsx_a=bool(values.get("dnsx_a", True)),
            dnsx_aaaa=bool(values.get("dnsx_aaaa", False)),
            dnsx_cname=bool(values.get("dnsx_cname", False)),
            dnsx_mx=bool(values.get("dnsx_mx", False)),
            dnsx_txt=bool(values.get("dnsx_txt", False)),
            dnsx_ns=bool(values.get("dnsx_ns", False)),
            dnsx_json=bool(values.get("dnsx_json", True)),
            dnsx_silent=bool(values.get("dnsx_silent", True)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.85)),
        )


class DnsxEngine(Engine):
    output_format = "jsonl"
    """dnsx DNS resolution engine.

    Resolves DNS records (A, AAAA, CNAME, MX, TXT, NS) for discovered
    subdomains and filters invalid hosts. Provides verified targets to
    downstream engines (httpx, Naabu, Katana, Nuclei, ffuf, OWASP ZAP).

    ``db`` and ``program_id`` are optional. When provided, resolved DNS
    records are persisted via ``Database.create_recon_source``,
    ``Database.record_recon_result``, ``Database.record_intel``, and
    ``Database.upsert_target``.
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
        self._config = DnsxEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._dnsx_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if a dnsx binary is discoverable."""
        self._dnsx_binary_path = self._discover_dnsx_binary()
        if self._dnsx_binary_path is None:
            self._health.mark_unhealthy(
                "dnsx binary not found",
                binary=None,
                install_hint=(
                    "Install dnsx from https://github.com/projectdiscovery/dnsx "
                    "or place it on PATH."
                ),
            )
            return False
        self._health.mark_healthy(
            "dnsx binary found", binary=self._dnsx_binary_path
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = DnsxEngineConfig.from_engine_config(config)
        if self._config.dnsx_binary:
            self._dnsx_binary_path = self._config.dnsx_binary
        elif not self._dnsx_binary_path:
            self._dnsx_binary_path = self._discover_dnsx_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """dnsx is CLI-based; start is a no-op beyond validation."""
        if not self._dnsx_binary_path:
            self._dnsx_binary_path = self._discover_dnsx_binary()
        if not self._dnsx_binary_path:
            raise RuntimeError(
                "dnsx binary not found; run install_check first"
            )
        self._health.mark_healthy("dnsx ready")

    async def health_check(self) -> EngineHealth:
        """Probe dnsx via its version flag."""
        if not self._dnsx_binary_path:
            self._health.mark_unhealthy("dnsx not configured")
            return self._health
        try:
            version = await self._run_version()
            if version:
                self._health.mark_healthy(
                    "dnsx reachable", dnsx_version=version
                )
            else:
                self._health.mark_degraded(
                    "dnsx reachable but version unknown"
                )
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """Stop any in-flight dnsx process."""
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(
                    self._process.wait(), timeout=timeout_seconds
                )
            except TimeoutError:
                try:
                    self._process.kill()
                except Exception:
                    pass
            except Exception:
                pass
            self._process = None
        for task in self._background_tasks:
            task.cancel()
        self._background_tasks.clear()
        self._health.mark_unhealthy("dnsx stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("dnsx shut down", errors=[])

    # -- controller: execution ------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        """Run dnsx against the context targets.

        Returns an EngineExecutionResult whose raw_results are normalized
        DNS record dicts. Results are recorded to the database when
        configured.
        """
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

        if not self._dnsx_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["dnsx not installed"],
            )

        program_id = context.program_id or self._program_id

        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                target_results = await self._run_dnsx(target)
                discovered.extend(target_results)
                self._log(
                    f"dnsx resolved {len(target_results)} records "
                    f"for {target}"
                )
            except Exception as exc:
                logger.exception("dnsx scan failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

            scope_rules = context.scope if isinstance(context.scope, list) else None
            if scope_rules:
                discovered = self._filter_scope(discovered, scope_rules)

        # Record findings to the database + intelligence layer.
        source_id = None
        if self._db is not None and program_id is not None:
            try:
                source_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record dnsx results to DB: %s", exc)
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
            targets_scanned=targets_scanned,
            raw_results=discovered,
            errors=errors,
            metrics={
                "records_resolved": len(discovered),
                "source_id": source_id,
            },
        )

    async def execute_stream(
        self, context: EngineExecutionContext
    ):
        """Async generator emitting StreamResult objects during execution."""
        result = await self.execute(context)
        yield StreamResult(
            execution_id=result.execution_id,
            engine_id=self.engine_id,
            sequence=0,
            kind="status",
            data={
                "status": result.status,
                "targets_scanned": result.targets_scanned,
                "metrics": result.metrics,
            },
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

    # -- dnsx subprocess helpers ----------------------------------------
    def _build_command(self) -> list[str]:
        """Build the dnsx command line (targets are fed via stdin)."""
        cmd = [
            self._dnsx_binary_path,
            "-timeout",
            str(int(self._config.dnsx_timeout_seconds)),
            "-rl",
            str(self._config.dnsx_rate_limit),
        ]
        if self._config.dnsx_json:
            cmd.append("-j")
        if self._config.dnsx_silent:
            cmd.append("-silent")
        if self._config.dnsx_a:
            cmd.append("-a")
        if self._config.dnsx_aaaa:
            cmd.append("-aaaa")
        if self._config.dnsx_cname:
            cmd.append("-cname")
        if self._config.dnsx_mx:
            cmd.append("-mx")
        if self._config.dnsx_txt:
            cmd.append("-txt")
        if self._config.dnsx_ns:
            cmd.append("-ns")
        if self._config.dnsx_resolvers:
            cmd.extend(["-r", self._config.dnsx_resolvers])
        return cmd

    async def _run_version(self) -> str | None:
        """Return dnsx's version string, or None if unavailable."""
        if not self._dnsx_binary_path:
            return None
        try:
            proc = await asyncio.create_subprocess_exec(
                self._dnsx_binary_path,
                "-version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=15.0
            )
            text = (stdout or b"").decode("utf-8", errors="replace").strip()
            if not text and stderr:
                text = stderr.decode("utf-8", errors="replace").strip()
            # dnsx version output contains: "Current Version: 1.3.1"
            import re
            match = re.search(r"Current Version:\s*([\d.]+)", text)
            if match:
                return match.group(1)
            return text or None
        except Exception:
            return None

    async def _run_dnsx(self, target: str) -> list[dict[str, Any]]:
        """Run dnsx against one target and return normalized results."""
        cmd = self._build_command()
        self._log(f"Running dnsx: {' '.join(cmd)} stdin=<{target}>")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"dnsx binary not executable: {exc}"
            ) from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=target.encode("utf-8")),
                timeout=self._config.dnsx_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"dnsx scan timed out for {target} after "
                f"{self._config.dnsx_timeout_seconds}s"
            )

        if proc.returncode not in (0, None):
            stderr_text = ""
            if stderr:
                try:
                    stderr_text = stderr.decode("utf-8",
                                                errors="replace")[:2000]
                except Exception:
                    stderr_text = "<unreadable>"
            raise RuntimeError(
                f"dnsx exited with code {proc.returncode}: "
                f"{stderr_text}"
            )

        results: list[dict[str, Any]] = []
        if stdout:
            for entry in self._run_parser(
                    stdout.decode("utf-8", errors="replace")):
                results.append(self._normalize_entry(entry, target))

        if stderr:
            self._log(
                f"dnsx stderr for {target}: "
                f"{stderr.decode('utf-8', errors='replace')[:500]}"
            )

        return results

    def _filter_scope(self, entries: list[dict[str, Any]],
                      scope_rules: list[dict]) -> list[dict[str, Any]]:
        """Drop entries whose host is outside the provided scope rules."""
        from ...core.scope import ProgramScope

        scope = ProgramScope.from_rules(scope_rules)
        return [e for e in entries
                if scope.is_in_scope(str(e.get("target") or ""))]

    def _normalize_entry(self, entry: dict[str, Any], target: str
                        ) -> dict[str, Any]:
        """Convert a raw dnsx JSON line into a normalized dict."""
        host = str(entry.get("host", "") or "").strip().lower().rstrip(".")
        if not host:
            return {}
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"DNS resolution: {host}",
            "description": (
                f"DNS records resolved for {host} by dnsx "
                f"(target: {target})"
            ),
            "target": host,
            "endpoint": host,
            "asset": {
                "asset_type": "subdomain",
                "value": host,
            },
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "dnsx",
            "discovery_method": "dns_resolution",
            "subdomain_source": "dnsx",
            "parent": target,
            "timestamp": str(
                entry.get("timestamp", datetime.now(UTC).isoformat())
            ),
            "ip": entry.get("a", [None])[0] if entry.get("a") else None,
            "a_records": entry.get("a", []),
            "aaaa_records": entry.get("aaaa", []),
            "cname_records": entry.get("cname", []),
            "mx_records": entry.get("mx", []),
            "txt_records": entry.get("txt", []),
            "ns_records": entry.get("ns", []),
            "resp_status": str(
                entry.get("status_code", entry.get("resp_status", ""))
            ),
            "resp_code": entry.get("resp_code", 0),
            "raw_dnsx_entry": entry,
        }

    # -- persistence --------------------------------------------------
    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist dnsx results to the Enumerator database."""
        if self._db is None:
            return 0
        query = "dnsx " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="dnsx",
            query=query,
            status="running",
        )
        count = 0
        for item in results:
            if not item:
                continue
            host = item.get("target", "") or item.get("host", "")
            if not host:
                continue
            raw = {
                "a_records": item.get("a_records", []),
                "aaaa_records": item.get("aaaa_records", []),
                "cname_records": item.get("cname_records", []),
                "mx_records": item.get("mx_records", []),
                "txt_records": item.get("txt_records", []),
                "ns_records": item.get("ns_records", []),
                "resp_status": item.get("resp_status", ""),
                "resp_code": item.get("resp_code", 0),
                "parent": item.get("parent", ""),
                "timestamp": item.get("timestamp", ""),
                "raw_dnsx_entry": item.get("raw_dnsx_entry", {}),
            }
            asset_id = self._db.upsert_target(
                program_id, host, "subdomain"
            )
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=host,
                confidence=self._config.confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=host,
                kind="recon",
                source="dnsx",
                confidence=int(self._config.confidence * 100),
                data=raw,
            )
            count += 1
        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )
        self._audit().write(
            "recon_source",
            kind="dnsx",
            query=query,
            found=count,
            confidence=self._config.confidence,
        )
        return source_id

    # -- controller: logs ----------------------------------------------
    def get_logs(self) -> list[str]:
        """Return collected dnsx scan logs."""
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        """Append a log entry."""
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    # -- discovery helpers --------------------------------------------
    def _discover_dnsx_binary(self) -> str | None:
        """Locate the dnsx binary via EngineInstaller or system lookup.

        Priority order:
          1. Explicitly configured path
          2. EngineInstaller managed location (engines/dnsx/)
          3. dnsx on PATH (dnsx, dnsx.exe)
          4. Common install locations
        """
        if self._config and self._config.dnsx_binary \
                and Path(self._config.dnsx_binary).exists():
            return self._config.dnsx_binary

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
        from ..installer import EngineInstaller
        installer = EngineInstaller()
        managed = installer.locate_binary("dnsx")
        if managed and Path(managed).exists():
            return managed

        bundled = self._bundled_dnsx_binary()
        if bundled is not None:
            return bundled

        for name in _DNSX_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found

        for location in _DNSX_COMMON_LOCATIONS:
            if Path(location).exists():
                return location
        return None

    @staticmethod
    def _project_root() -> Path:
        """Return the Enumerator project root directory."""
        return Path(__file__).resolve().parent.parent.parent.parent

    @staticmethod
    def _bundled_dnsx_binary() -> str | None:
        """Return the bundled dnsx binary path if it exists."""
        root = DnsxEngine._project_root()
        candidates = [
            root / "engines" / "dnsx" / "dnsx",
            root / "engines" / "dnsx" / "dnsx.exe",
        ]
        for cand in candidates:
            if cand.exists():
                return str(cand)
        return None

    def _audit(self) -> Any:
        from ...core.audit import AuditLog
        return AuditLog(
            self.config.values.get("audit_log", "reports/audit.jsonl")
            if self.config.values else "reports/audit.jsonl"
        )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<DnsxEngine {self.engine_id} "
            f"binary={self._dnsx_binary_path} "
            f"status={self.status.value}>"
        )
