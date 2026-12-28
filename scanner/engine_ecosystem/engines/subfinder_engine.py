"""Subfinder engine — concrete Engine contract implementation.

Subfinder performs passive subdomain enumeration. Enumerator *orchestrates*
Subfinder — it detects/installs it, feeds it targets, collects its JSON
output, translates results into normalized Enumerator data structures, and
records them into the intelligence layer and database.

Subfinder is never modified or replaced. All discovery logic runs inside
Subfinder itself. This module only:

  * detects an installed Subfinder binary (or documents how to install it)
  * runs Subfinder as a short-lived CLI process against a target
  * parses Subfinder's JSON output into normalized asset dicts
  * records results into the Enumerator database when a Database handle is
    provided
  * exposes results through the intelligence layer for downstream engines

All external-process and network failures are contained so a Subfinder problem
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.subfinder")

# Default Subfinder binary names / common install locations.
_SUBFINDER_BINARY_NAMES = ["subfinder", "subfinder.exe"]
_SUBFINDER_COMMON_LOCATIONS = [
    "/usr/local/bin/subfinder",
    "/usr/bin/subfinder",
    "/opt/subfinder/subfinder",
    str(Path.home() / "go" / "bin" / "subfinder"),
    "C:\\Program Files\\Subfinder\\subfinder.exe",
    "C:\\Program Files (x86)\\Subfinder\\subfinder.exe",
]

# Default Subfinder configuration.
_DEFAULT_SUBFINDER_TIMEOUT = 300.0
_DEFAULT_SUBFINDER_THREADS = 10


@dataclass
class SubfinderEngineConfig:
    """Configuration for the Subfinder engine."""

    subfinder_binary: str | None = None
    subfinder_timeout_seconds: float = _DEFAULT_SUBFINDER_TIMEOUT
    subfinder_source_timeout_seconds: int = 30
    subfinder_threads: int = _DEFAULT_SUBFINDER_THREADS
    subfinder_silent: bool = True
    subfinder_json: bool = True
    subfinder_sources: str | None = None
    subfinder_exclude_sources: str | None = None
    subfinder_recursive: bool = False
    subfinder_all: bool = False
    subfinder_rate_limit: int = 0
    subfinder_max_time: int = 10
    subfinder_resolvers: str | None = None
    subfinder_resolver_list: str | None = None
    subfinder_provider_config: str | None = None
    subfinder_collect_sources: bool = False
    subfinder_ip: bool = False
    subfinder_cdn: bool = False
    subfinder_active: bool = False
    subfinder_exclude_ips: bool = False
    subfinder_no_passive: bool = True
    subfinder_no_color: bool = False
    subfinder_verbose: bool = False
    subfinder_output: str | None = None
    subfinder_proxy: str | None = None
    record_to_db: bool = True
    deduplicate: bool = True
    confidence: float = 0.75

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> SubfinderEngineConfig:
        values = config.values or {}
        # The capability layer translates UI settings to keys like
        # subfinder_timeout / subfinder_threads; accept both the UI and
        # engine-native names so translated settings take effect.
        # The per-source network timeout (GUI `network_timeout`) must NOT be
        # reused as the total execution budget: it is a single-request timeout,
        # so using it here would kill long enumerations early. Keep the two
        # separate. The total budget is at least Subfinder's own max-time
        # (minutes) plus a buffer, and may be raised by an explicit total.
        max_time = int(values.get("subfinder_max_time", 10) or 10)
        source_timeout = int(values.get("subfinder_timeout", 30) or 30)
        explicit_total = values.get("subfinder_timeout_seconds")
        total_timeout = max(
            float(explicit_total) if explicit_total is not None else 0.0,
            max_time * 60,
        ) + 60
        threads_raw = values.get("subfinder_threads", _DEFAULT_SUBFINDER_THREADS)
        try:
            threads_val = int(threads_raw)
        except (TypeError, ValueError):
            threads_val = _DEFAULT_SUBFINDER_THREADS
        # UI multiselect sends lists; Subfinder expects comma-joined strings.
        sources_raw = values.get("subfinder_sources")
        if isinstance(sources_raw, (list, tuple)):
            sources_raw = ",".join(str(x) for x in sources_raw) if sources_raw else None
        exclude_raw = values.get("subfinder_exclude_sources")
        if isinstance(exclude_raw, (list, tuple)):
            exclude_raw = ",".join(str(x) for x in exclude_raw) if exclude_raw else None
        confidence_raw = values.get("confidence", 0.75)
        try:
            confidence_val = float(confidence_raw)
        except (TypeError, ValueError):
            confidence_val = 0.75
        return cls(
            subfinder_binary=values.get("subfinder_binary"),
            subfinder_timeout_seconds=total_timeout,
            subfinder_source_timeout_seconds=source_timeout,
            subfinder_threads=threads_val,
            subfinder_silent=bool(values.get("subfinder_silent", True)),
            subfinder_json=bool(values.get("subfinder_json", True)),
            subfinder_sources=sources_raw or None,
            subfinder_exclude_sources=exclude_raw or None,
            subfinder_recursive=bool(
                values.get("subfinder_recursive", False)
            ),
            subfinder_all=bool(values.get("subfinder_all", False)),
            subfinder_rate_limit=int(values.get("subfinder_rate_limit", 0) or 0),
            subfinder_max_time=int(values.get("subfinder_max_time", 10) or 10),
            subfinder_resolvers=values.get("subfinder_resolvers") or None,
            subfinder_resolver_list=values.get("subfinder_resolver_list") or None,
            subfinder_provider_config=values.get("subfinder_provider_config") or None,
            subfinder_collect_sources=bool(values.get("subfinder_collect_sources", False)),
            subfinder_ip=bool(values.get("subfinder_ip", False)),
            subfinder_cdn=bool(values.get("subfinder_cdn", False)),
            subfinder_active=bool(values.get("subfinder_active", False)),
            subfinder_exclude_ips=bool(values.get("subfinder_exclude_ips", False)),
            subfinder_no_passive=bool(values.get("subfinder_no_passive", True)),
            subfinder_no_color=bool(values.get("subfinder_no_color", False)),
            subfinder_verbose=bool(values.get("subfinder_verbose", False)),
            subfinder_output=values.get("subfinder_output") or None,
            subfinder_proxy=values.get("subfinder_proxy") or None,
            record_to_db=bool(values.get("record_to_db", True)),
            deduplicate=bool(values.get("deduplicate", True)),
            confidence=confidence_val,
        )


class SubfinderEngine(Engine):
    output_format = "jsonl"
    """Subfinder passive subdomain enumeration engine.

    Lifecycle:
        install_check -> configure -> start -> health_check ->
        execute (run subfinder, parse JSON output) -> stop -> shutdown

    ``db`` and ``program_id`` are optional. When provided, discovered
    subdomains are persisted via ``Database.create_recon_source``,
    ``Database.record_recon_result``, and ``Database.record_intel``.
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
        self._config = SubfinderEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._subfinder_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()
        self._cancelled: bool = False

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if a Subfinder binary is discoverable."""
        self._subfinder_binary_path = self._discover_subfinder_binary()
        if self._subfinder_binary_path is None:
            self._health.mark_unhealthy(
                "Subfinder binary not found",
                binary=None,
                install_hint=(
                    "Install Subfinder from "
                    "https://github.com/projectdiscovery/subfinder "
                    "or place it on PATH."
                ),
            )
            return False
        self._health.mark_healthy(
            "Subfinder binary found",
            binary=self._subfinder_binary_path,
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = SubfinderEngineConfig.from_engine_config(config)
        if self._config.subfinder_binary:
            self._subfinder_binary_path = self._config.subfinder_binary
        elif not self._subfinder_binary_path:
            self._subfinder_binary_path = self._discover_subfinder_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """Subfinder is CLI-based; start is a no-op beyond validation."""
        if not self._subfinder_binary_path:
            self._subfinder_binary_path = self._discover_subfinder_binary()
        if not self._subfinder_binary_path:
            raise RuntimeError(
                "Subfinder binary not found; run install_check first"
            )
        self._health.mark_healthy("Subfinder ready")

    async def health_check(self) -> EngineHealth:
        """Probe Subfinder via its version flag."""
        if not self._subfinder_binary_path:
            self._health.mark_unhealthy("Subfinder not configured")
            return self._health
        try:
            version = await self._run_version()
            if version:
                self._health.mark_healthy(
                    "Subfinder reachable", subfinder_version=version
                )
            else:
                self._health.mark_degraded(
                    "Subfinder reachable but version unknown"
                )
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 3) -> None:
        """Stop any in-flight Subfinder process."""
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(),
                                       timeout=timeout_seconds)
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
        self._health.mark_unhealthy("Subfinder stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("Subfinder shut down", errors=[])

    # -- controller: execution ------------------------------------------
    async def execute(self, context: EngineExecutionContext
                      ) -> EngineExecutionResult:
        """Run Subfinder against the context targets.

        Returns an EngineExecutionResult whose raw_results are normalized
        subdomain discovery dicts. Results are recorded to the database when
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

        if not self._subfinder_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["Subfinder not installed"],
            )

        program_id = context.program_id or self._program_id

        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                target_results = await self._run_subfinder(target)
                discovered.extend(target_results)
                self._log(
                    f"Subfinder discovered {len(target_results)} "
                    f"subdomains for {target}"
                )
            except Exception as exc:
                logger.exception("Subfinder scan failed for %s: %s", target,
                                 exc)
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
                logger.warning("failed to record Subfinder results to DB: %s",
                               exc)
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
                "subdomains_found": len(discovered),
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

    # -- Subfinder subprocess helpers -----------------------------------
    def _build_command(self, target: str) -> list[str]:
        """Build the Subfinder command line for a target."""
        cmd = [
            self._subfinder_binary_path,
            "-d",
            target,
            "-timeout",
            str(int(self._config.subfinder_source_timeout_seconds)),
            "-t",
            str(self._config.subfinder_threads),
        ]
        if self._config.subfinder_json:
            cmd.append("-json")
        if self._config.subfinder_silent:
            cmd.append("-silent")
        if self._config.subfinder_recursive:
            cmd.append("-recursive")
        if self._config.subfinder_sources:
            cmd.extend(["-sources", self._config.subfinder_sources])
        if self._config.subfinder_exclude_sources:
            cmd.extend(
                ["-exclude-sources", self._config.subfinder_exclude_sources]
            )
        if self._config.subfinder_all:
            cmd.append("-all")
        if self._config.subfinder_rate_limit and self._config.subfinder_rate_limit > 0:
            cmd.extend(["-rate-limit", str(self._config.subfinder_rate_limit)])
        if self._config.subfinder_max_time and self._config.subfinder_max_time > 0:
            cmd.extend(["-max-time", str(self._config.subfinder_max_time)])
        if self._config.subfinder_resolvers:
            cmd.extend(["-r", self._config.subfinder_resolvers])
        if self._config.subfinder_resolver_list:
            cmd.extend(["-rL", self._config.subfinder_resolver_list])
        if self._config.subfinder_provider_config:
            cmd.extend(["-pc", self._config.subfinder_provider_config])
        if self._config.subfinder_collect_sources:
            cmd.append("-cs")
        if self._config.subfinder_ip:
            cmd.append("-ip")
        if self._config.subfinder_cdn:
            cmd.append("-cdn")
        if self._config.subfinder_active or not self._config.subfinder_no_passive:
            cmd.append("-active")
        if self._config.subfinder_exclude_ips:
            cmd.append("-exclude-ip")
        if self._config.subfinder_no_color:
            cmd.append("-no-color")
        if self._config.subfinder_verbose:
            cmd.append("-v")
        if self._config.subfinder_output:
            cmd.extend(["-o", self._config.subfinder_output])
        if self._config.subfinder_proxy:
            cmd.extend(["-proxy", self._config.subfinder_proxy])
        return cmd

    async def _run_version(self) -> str | None:
        """Return Subfinder's version string, or None if unavailable."""
        if not self._subfinder_binary_path:
            return None
        try:
            proc = await asyncio.create_subprocess_exec(
                self._subfinder_binary_path,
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
            # Subfinder version output looks like: "subfinder v1.2.3"
            for token in text.split():
                if token.startswith("v"):
                    return token[1:]
            return text or None
        except Exception:
            return None

    async def _run_subfinder(self, target: str) -> list[dict[str, Any]]:
        """Run Subfinder against one target and return normalized results."""
        cmd = self._build_command(target)
        self._log(f"Running Subfinder: {' '.join(cmd)}")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Subfinder binary not executable: {exc}"
            ) from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._config.subfinder_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"Subfinder scan timed out for {target} after "
                f"{self._config.subfinder_timeout_seconds}s"
            )

        if proc.returncode not in (0, None, 2):
            stderr_text = ""
            if stderr:
                try:
                    stderr_text = stderr.decode("utf-8",
                                                errors="replace")[:2000]
                except Exception:
                    stderr_text = "<unreadable>"
            raise RuntimeError(
                f"Subfinder exited with code {proc.returncode}: "
                f"{stderr_text}"
            )

        if proc.returncode == 2 and not stdout:
            stderr_text = ""
            if stderr:
                try:
                    stderr_text = stderr.decode("utf-8",
                                                errors="replace")[:2000]
                except Exception:
                    stderr_text = "<unreadable>"
            raise RuntimeError(
                f"Subfinder exited with code {proc.returncode}: "
                f"{stderr_text}"
            )

        results: list[dict[str, Any]] = []
        if stdout:
            for entry in self._run_parser(
                    stdout.decode("utf-8", errors="replace")):
                results.append(self._normalize_entry(entry, target))

        if stderr:
            self._log(
                f"Subfinder stderr for {target}: "
                f"{stderr.decode('utf-8', errors='replace')[:500]}"
            )

        return results

    async def discover_stream(self, target: str, seen_hosts: set[str] | None = None, source_id: int | None = None):
        """Run Subfinder against one target, yielding findings as they arrive.

        Yields normalized finding dicts. Reads stdout line-by-line so the
        caller can stream results to the UI in real time instead of waiting
        for the whole scan to finish. Persists each finding to the database
        when a database handle and program id are available.
        """
        if not self._subfinder_binary_path:
            self._subfinder_binary_path = self._discover_subfinder_binary()
        if not self._subfinder_binary_path:
            raise RuntimeError("Subfinder binary not found")

        # Track raw output and source_id for this scan target.
        self._raw_output_lines = []
        self.last_source_id = None
        self._cancelled = False

        cmd = self._build_command(target)
        self._log(f"Running Subfinder (streaming): {' '.join(cmd)}")

        # Set up database persistence if available.
        program_id = self._program_id
        db = self._db
        owns_source = False
        if source_id is None and db is not None and program_id is not None:
            try:
                source_id = db.create_recon_source(
                    program_id=program_id,
                    kind="subfinder",
                    query=f"subfinder {target}",
                    status="running",
                )
                owns_source = True
            except Exception as exc:
                logger.warning("failed to create recon source: %s", exc)
                source_id = None
        if source_id is not None:
            self.last_source_id = source_id

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Subfinder binary not executable: {exc}"
            ) from exc

        self._process = proc
        count = 0
        if seen_hosts is None:
            seen_hosts = set()
        try:
            async for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                # Collect raw lines before JSON parsing.
                self._raw_output_lines.append(line)
                if not line:
                    continue
                # Subfinder with -json emits one JSON object per line.
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    self._log(f"Non-JSON line: {line[:200]}")
                    continue
                result = self._normalize_entry(entry, target)
                if not result:
                    continue

                host = result.get("target", "") or result.get("host", "")
                host = str(host).strip().lower().rstrip(".") if host else ""
                if not host:
                    continue

                # Deduplicate within this scan.
                if self._config.deduplicate and host in seen_hosts:
                    continue
                seen_hosts.add(host)

                # Persist to database as the finding arrives (if enabled).
                if (
                    self._config.record_to_db
                    and db is not None
                    and program_id is not None
                    and source_id is not None
                ):
                    try:
                        raw = {
                            "source": result.get("subdomain_source", "subfinder"),
                            "timestamp": result.get("timestamp", ""),
                            "discovery_method": result.get("discovery_method", "passive_recon"),
                            "raw_subfinder_entry": result.get("raw_subfinder_entry", {}),
                        }
                        asset_id = db.upsert_target(
                            program_id, host, "subdomain"
                        )
                        db.record_recon_result(
                            source_id=source_id,
                            asset_value=host,
                            confidence=self._config.confidence,
                            raw=raw,
                            asset_id=asset_id,
                        )
                        db.record_intel(
                            program_id=program_id,
                            asset_value=host,
                            kind="recon",
                            source="subfinder",
                            confidence=int(self._config.confidence * 100),
                            data=raw,
                        )
                        try:
                            db.relate(program_id, "domain", target, "subdomain", host, "has_subdomain")
                        except Exception:
                            pass
                    except Exception as exc:
                        logger.warning("failed to persist finding: %s", exc)

                count += 1
                yield result
        finally:
            self._process = None
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

            # Finish the recon source only if this call created it.
            if owns_source and db is not None and program_id is not None and source_id is not None:
                try:
                    db.finish_recon_source(
                        source_id=source_id,
                        status="cancelled" if getattr(self, "_cancelled", False) else "completed",
                        result_count=count,
                    )
                except Exception as exc:
                    logger.warning("failed to finish recon source: %s", exc)
                try:
                    self._audit().write(
                        "recon_source",
                        kind="subfinder",
                        query=f"subfinder {target}",
                        found=count,
                        confidence=self._config.confidence,
                    )
                except Exception:
                    pass

    def _filter_scope(self, entries: list[dict[str, Any]],
                      scope_rules: list[dict]) -> list[dict[str, Any]]:
        """Drop entries whose host is outside the provided scope rules."""
        from ...core.scope import ProgramScope

        scope = ProgramScope.from_rules(scope_rules)
        return [e for e in entries
                if scope.is_in_scope(str(e.get("target") or ""))]

    def _normalize_entry(self, entry: dict[str, Any], target: str
                        ) -> dict[str, Any]:
        """Convert a raw Subfinder JSON line into a normalized dict."""
        host = str(entry.get("host", "") or "").strip().lower().rstrip(".")
        if not host:
            return {}
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Subdomain discovered: {host}",
            "description": (
                f"Subdomain {host} discovered for target {target} by Subfinder"
            ),
            "target": host,
            "endpoint": host,
            "asset": {
                "asset_type": "subdomain",
                "value": host,
            },
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._config.confidence,
            "source_engine": "subfinder",
            "discovery_method": "passive_recon",
            "subdomain_source": entry.get("source", "subfinder"),
            "timestamp": entry.get("timestamp", ""),
            "raw_subfinder_entry": entry,
        }

    # -- persistence --------------------------------------------------
    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist Subfinder results to the Enumerator database."""
        if self._db is None:
            return 0
        query = "subfinder " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="subfinder",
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
                "source": item.get("subdomain_source", "subfinder"),
                "timestamp": item.get("timestamp", ""),
                "discovery_method": item.get("discovery_method",
                                             "passive_recon"),
                "raw_subfinder_entry": item.get("raw_subfinder_entry", {}),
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
                source="subfinder",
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
            kind="subfinder",
            query=query,
            found=count,
            confidence=self._config.confidence,
        )
        return source_id

    # -- controller: logs ----------------------------------------------
    def get_logs(self) -> list[str]:
        """Return collected Subfinder scan logs."""
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        """Append a log entry."""
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    # -- discovery helpers --------------------------------------------
    def _discover_subfinder_binary(self) -> str | None:
        """Locate the Subfinder binary via EngineInstaller or system lookup.

        Priority order:
          1. Explicitly configured path
          2. EngineInstaller managed location (engines/subfinder/)
          3. Subfinder on PATH (subfinder, subfinder.exe)
          4. Common install locations
        """
        if self._config and self._config.subfinder_binary and Path(self._config.subfinder_binary).exists():
            return self._config.subfinder_binary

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
        managed = installer.locate_binary("subfinder")
        if managed and Path(managed).exists():
            return managed

        bundled = self._bundled_subfinder_binary()
        if bundled is not None:
            return bundled

        for name in _SUBFINDER_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found

        for location in _SUBFINDER_COMMON_LOCATIONS:
            if Path(location).exists():
                return location
        return None

    @staticmethod
    def _project_root() -> Path:
        """Return the Enumerator project root directory."""
        return Path(__file__).resolve().parent.parent.parent.parent

    @staticmethod
    def _bundled_subfinder_binary() -> str | None:
        """Return the bundled Subfinder binary path if it exists."""
        root = SubfinderEngine._project_root()
        candidates = [
            root / "engines" / "subfinder" / "subfinder",
            root / "engines" / "subfinder" / "subfinder.exe",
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
            f"<SubfinderEngine {self.engine_id} "
            f"binary={self._subfinder_binary_path} "
            f"status={self.status.value}>"
        )
