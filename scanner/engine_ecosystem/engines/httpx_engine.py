"""httpx engine — concrete Engine contract implementation.

httpx performs fast HTTP probing and service enumeration. Enumerator
orchestrates httpx — it detects/installs it, feeds it verified hosts (from
Subfinder + dnsx), collects its JSON output, translates results into
normalized Enumerator data structures, and records them into the intelligence
layer and database.

httpx is never modified or replaced. All discovery logic runs inside httpx
itself. This module only:

  * detects an installed httpx binary (or documents how to install it)
  * runs httpx as a short-lived CLI process against verified hosts
  * parses httpx's JSON output into normalized asset dicts
  * records results into the Enumerator database when a Database handle is
    provided
  * exposes results through the intelligence layer for downstream engines
    (Katana, Nuclei, Naabu, ffuf, OWASP ZAP, screenshot modules, ...)

All external-process and network failures are contained so an httpx problem
never crashes Enumerator.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, AsyncGenerator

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.httpx")

# Default httpx binary names / common install locations.
_HTTPX_BINARY_NAMES = ["httpx", "httpx.exe"]
_HTTPX_COMMON_LOCATIONS = [
    "/usr/local/bin/httpx",
    "/usr/bin/httpx",
    "/opt/httpx/httpx",
    str(Path.home() / "go" / "bin" / "httpx"),
    "C:\\Program Files\\httpx\\httpx.exe",
    "C:\\Program Files (x86)\\httpx\\httpx.exe",
]

# Default httpx configuration.
_DEFAULT_HTTPX_TIMEOUT = 30.0
_DEFAULT_HTTPX_RETRIES = 2
_DEFAULT_HTTPX_RATE_LIMIT = 200
_DEFAULT_HTTPX_THREADS = 50


@dataclass
class HttpxEngineConfig:
    """Configuration for the httpx engine."""

    httpx_binary: str | None = None
    httpx_timeout_seconds: float = _DEFAULT_HTTPX_TIMEOUT
    httpx_retries: int = _DEFAULT_HTTPX_RETRIES
    httpx_rate_limit: int = _DEFAULT_HTTPX_RATE_LIMIT
    httpx_threads: int = _DEFAULT_HTTPX_THREADS
    httpx_title: bool = True
    httpx_technologies: bool = True
    httpx_tls_probe: bool = True
    httpx_cdn: bool = True
    httpx_resolvers: str | None = None
    httpx_include_all: bool = True
    httpx_follow_redirects: bool = True
    httpx_max_redirects: int = 10
    httpx_status_codes: str | None = None
    httpx_json: bool = True
    httpx_silent: bool = True
    record_to_db: bool = True
    confidence: float = 0.8

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> HttpxEngineConfig:
        values = config.values or {}
        return cls(
            httpx_binary=values.get("httpx_binary"),
            httpx_timeout_seconds=float(
                values.get("httpx_timeout_seconds", _DEFAULT_HTTPX_TIMEOUT)
            ),
            httpx_retries=int(values.get("httpx_retries", _DEFAULT_HTTPX_RETRIES)),
            httpx_rate_limit=int(
                values.get("httpx_rate_limit", _DEFAULT_HTTPX_RATE_LIMIT)
            ),
            httpx_threads=int(
                values.get("httpx_threads", _DEFAULT_HTTPX_THREADS)
            ),
            httpx_title=bool(values.get("httpx_title", True)),
            httpx_technologies=bool(values.get("httpx_technologies", True)),
            httpx_tls_probe=bool(values.get("httpx_tls_probe", True)),
            httpx_cdn=bool(values.get("httpx_cdn", True)),
            httpx_resolvers=values.get("httpx_resolvers"),
            httpx_include_all=bool(values.get("httpx_include_all", True)),
            httpx_follow_redirects=bool(values.get("httpx_follow_redirects", True)),
            httpx_max_redirects=int(values.get("httpx_max_redirects", 10)),
            httpx_status_codes=values.get("httpx_status_codes"),
            httpx_json=bool(values.get("httpx_json", True)),
            httpx_silent=bool(values.get("httpx_silent", True)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.8)),
        )


class HttpxEngine(Engine):
    output_format = "jsonl"
    """httpx HTTP probing and service enumeration engine.

    Probes verified hosts (from Subfinder + dnsx) for live HTTP/HTTPS
    services and collects rich metadata: status codes, titles, technologies,
    TLS certificates, headers, response times, redirects, and more.

    ``db`` and ``program_id`` are optional. When provided, probing results
    are persisted via ``Database.create_recon_source``,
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
        self._config = HttpxEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._httpx_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if an httpx binary is discoverable."""
        self._httpx_binary_path = self._discover_httpx_binary()
        if self._httpx_binary_path is None:
            self._health.mark_unhealthy(
                "httpx binary not found",
                binary=None,
                install_hint=(
                    "Install httpx from "
                    "https://github.com/projectdiscovery/httpx "
                    "or place it on PATH."
                ),
            )
            return False
        self._health.mark_healthy(
            "httpx binary found", binary=self._httpx_binary_path
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = HttpxEngineConfig.from_engine_config(config)
        if self._config.httpx_binary:
            self._httpx_binary_path = self._config.httpx_binary
        elif not self._httpx_binary_path:
            self._httpx_binary_path = self._discover_httpx_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """httpx is CLI-based; start is a no-op beyond validation."""
        if not self._httpx_binary_path:
            self._httpx_binary_path = self._discover_httpx_binary()
        if not self._httpx_binary_path:
            raise RuntimeError(
                "httpx binary not found; run install_check first"
            )
        self._health.mark_healthy("httpx ready")

    async def health_check(self) -> EngineHealth:
        """Probe httpx via its version flag."""
        if not self._httpx_binary_path:
            self._health.mark_unhealthy("httpx not configured")
            return self._health
        try:
            version = await self._run_version()
            if version:
                self._health.mark_healthy(
                    "httpx reachable", httpx_version=version
                )
            else:
                self._health.mark_degraded(
                    "httpx reachable but version unknown"
                )
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """Stop any in-flight httpx process."""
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
        self._health.mark_unhealthy("httpx stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("httpx shut down", errors=[])

    # -- controller: execution ------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        """Run httpx against the context targets.

        Returns an EngineExecutionResult whose raw_results are normalized
        HTTP service dicts. Results are recorded to the database when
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

        if not self._httpx_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["httpx not installed"],
            )

        program_id = context.program_id or self._program_id

        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                target_results = await self._run_httpx(target)
                discovered.extend(target_results)
                self._log(
                    f"httpx probed {len(target_results)} services "
                    f"for {target}"
                )
            except Exception as exc:
                logger.exception("httpx scan failed for %s: %s", target, exc)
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
                logger.warning("failed to record httpx results to DB: %s", exc)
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
                "services_found": len(discovered),
                "source_id": source_id,
            },
        )

    async def execute_stream(
        self, context: EngineExecutionContext
    ):
        """Async generator emitting StreamResult objects during execution."""
        started_at = datetime.now(UTC)
        targets = context.targets or []
        if not targets:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0},
            )
            return

        if not self._httpx_binary_path:
            self._httpx_binary_path = self._discover_httpx_binary()
        if not self._httpx_binary_path:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0},
            )
            return

        program_id = context.program_id or self._program_id
        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0
        sequence = 0

        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=sequence,
            kind="status",
            data={"status": "running", "targets_scanned": 0},
        )

        for target in targets:
            try:
                targets_scanned += 1
                async for entry in self._run_httpx_stream(target):
                    sequence += 1
                    discovered.append(entry)
                    yield StreamResult(
                        execution_id=context.execution_id,
                        engine_id=self.engine_id,
                        sequence=sequence,
                        kind="finding",
                        data=entry,
                    )
                self._log(
                    f"httpx probed services for {target}"
                )
            except Exception as exc:
                logger.exception("httpx scan failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")
                sequence += 1
                yield StreamResult(
                    execution_id=context.execution_id,
                    engine_id=self.engine_id,
                    sequence=sequence,
                    kind="log",
                    data={"error": f"{target}: {exc}"},
                )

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
                logger.warning("failed to record httpx results to DB: %s", exc)
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        status = "completed" if not errors else "partial"
        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=sequence + 1,
            kind="status",
            data={
                "status": status,
                "targets_scanned": targets_scanned,
                "metrics": {
                    "services_found": len(discovered),
                    "source_id": source_id,
                },
            },
        )

    # -- httpx subprocess helpers ----------------------------------------
    def _build_command(self) -> list[str]:
        """Build the httpx command line (targets are fed via stdin)."""
        cmd = [
            self._httpx_binary_path,
            "-timeout",
            str(int(self._config.httpx_timeout_seconds)),
            "-retries",
            str(self._config.httpx_retries),
            "-rl",
            str(self._config.httpx_rate_limit),
            "-t",
            str(self._config.httpx_threads),
        ]
        if self._config.httpx_status_codes:
            # -mc (match-code) filters responses by status code. -sc only
            # toggles printing the status code and rejects a value.
            cmd.extend(["-mc", self._config.httpx_status_codes])
        if self._config.httpx_resolvers:
            cmd.extend(["-r", self._config.httpx_resolvers])
        if self._config.httpx_json:
            cmd.append("-j")
            # Include response headers ("header" in JSON) so technology
            # detection and the GUI see real headers, not empty values.
            cmd.append("-irh")
        if self._config.httpx_silent:
            cmd.append("-silent")
        if self._config.httpx_title:
            cmd.append("-title")
        if self._config.httpx_technologies:
            cmd.append("-td")
        if self._config.httpx_tls_probe:
            cmd.append("-tls-probe")
        if self._config.httpx_cdn:
            cmd.append("-cdn")
        if self._config.httpx_follow_redirects:
            cmd.append("-fr")
        if self._config.httpx_max_redirects:
            # -maxr is max redirects; -mr is match-regex in httpx.
            cmd.extend(["-maxr", str(self._config.httpx_max_redirects)])
        # httpx probes and prints every live response by default, so
        # httpx_include_all needs no flag (there is no -a option in httpx).
        return cmd

    async def _run_version(self) -> str | None:
        """Return httpx's version string, or None if unavailable."""
        if not self._httpx_binary_path:
            return None
        try:
            proc = await asyncio.create_subprocess_exec(
                self._httpx_binary_path,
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
            # httpx version output contains: "Current Version: v1.13.1"
            import re
            match = re.search(r"Current Version:\s*v?([\d.]+)", text)
            if match:
                return match.group(1)
            return text or None
        except Exception:
            return None

    async def _run_httpx(self, target: str) -> list[dict[str, Any]]:
        """Run httpx against one target and return normalized results."""
        cmd = self._build_command()
        self._log(f"Running httpx: {' '.join(cmd)} stdin=<{target}>")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"httpx binary not executable: {exc}"
            ) from exc

        # The per-request timeout does not cover retries, TLS probes and
        # process shutdown, so the overall process timeout needs headroom.
        overall_timeout = (
            self._config.httpx_timeout_seconds
            * (max(0, int(self._config.httpx_retries)) + 1)
            + 15.0
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=target.encode("utf-8")),
                timeout=overall_timeout,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"httpx scan timed out for {target} after "
                f"{self._config.httpx_timeout_seconds}s"
            )

        if proc.returncode not in (0, None):
            stderr_text = ""
            if stderr:
                try:
                    stderr_text = stderr.decode("utf-8", errors="replace")[:2000]
                except Exception:
                    stderr_text = "<unreadable>"
            raise RuntimeError(
                f"httpx exited with code {proc.returncode}: "
                f"{stderr_text}"
            )

        results: list[dict[str, Any]] = []
        if stdout:
            for entry in self._run_parser(
                    stdout.decode("utf-8", errors="replace")):
                results.append(self._normalize_entry(entry, target))

        if stderr:
            self._log(
                f"httpx stderr for {target}: "
                f"{stderr.decode('utf-8', errors='replace')[:500]}"
            )

        return results

    async def _run_httpx_stream(self, target: str) -> AsyncGenerator[dict[str, Any], None]:
        """Run httpx against one target and yield normalized results incrementally."""
        cmd = self._build_command()
        self._log(f"Running httpx: {' '.join(cmd)} stdin=<{target}>")

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"httpx binary not executable: {exc}"
            ) from exc

        # Feed targets to httpx via stdin
        try:
            if proc.stdin is not None:
                proc.stdin.write(target.encode("utf-8") + b"\n")
                await proc.stdin.drain()
                proc.stdin.close()
        except Exception:
            pass

        stderr_data: list[str] = []
        try:
            async for line in proc.stdout:
                raw = (line or b"").decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                # httpx -j emits one JSON object per line
                if raw.startswith("{"):
                    try:
                        obj = json.loads(raw)
                        entry = self._normalize_entry(obj, target)
                        if entry:
                            yield entry
                    except (json.JSONDecodeError, Exception):
                        # skip malformed lines; never abort the scan
                        pass
            # Collect stderr after stdout is exhausted
            if proc.stderr is not None:
                stderr = await asyncio.wait_for(
                    proc.stderr.read(), timeout=5.0
                )
                stderr_data = stderr.decode("utf-8", errors="replace")
            else:
                stderr_data = ""
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"httpx scan timed out for {target} after "
                f"{self._config.httpx_timeout_seconds}s"
            )
        except Exception as exc:
            logger.exception("httpx stream failed for %s: %s", target, exc)
            raise
        finally:
            with contextlib.suppress(Exception):
                await proc.wait()

        # Report non-zero exit code matching execute() behavior
        rc = proc.returncode
        if rc not in (0, None):
            stderr_text = stderr_data[:2000] if stderr_data else ""
            raise RuntimeError(
                f"httpx exited with code {rc}: {stderr_text}"
            )

    def _filter_scope(self, entries: list[dict[str, Any]],
                      scope_rules: list[dict]) -> list[dict[str, Any]]:
        """Drop entries whose host is outside the provided scope rules."""
        from ...core.scope import ProgramScope

        scope = ProgramScope.from_rules(scope_rules)
        return [e for e in entries
                if scope.is_in_scope(str(e.get("target") or ""))]

    def _normalize_entry(self, entry: dict[str, Any], target: str
                        ) -> dict[str, Any]:
        """Convert a raw httpx JSON line into a normalized dict.

        httpx v1.x JSON output fields include: url, method, scheme, host,
        port, path, status_code, status_line, content_length, content_type,
        response_time, raw_headers, headers, body_hash, response_hash,
        title, favicon_hash, technologies, tls, cname, redirect_location,
        redirect_chain, ip, asn, is_cdn.
        """
        host = str(entry.get("host", "") or "").strip().lower().rstrip(".")
        if not host:
            return {}

        url = str(entry.get("url", "") or "")
        scheme = str(entry.get("scheme", "") or "")
        port = entry.get("port", 0)
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = 0

        tls_info = entry.get("tls") or {}
        # httpx v1.13 emits "tech"; older builds/JSON use "technologies".
        technologies = entry.get("technologies") or entry.get("tech") or []
        headers = entry.get("headers") or entry.get("header") or {}
        if not isinstance(headers, dict):
            headers = {}
        ct_header = ""
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                ct_header = str(value or "")
        # httpx v1.13 emits durations as strings such as "18.1071ms".
        response_time = entry.get("response_time")
        if response_time is None:
            raw_time = str(entry.get("time", "") or "").strip().lower()
            response_time = 0.0
            try:
                if raw_time.endswith("ms"):
                    response_time = float(raw_time[:-2]) / 1000.0
                elif raw_time.endswith("s"):
                    response_time = float(raw_time[:-1])
            except ValueError:
                response_time = 0.0
        redirect_chain = entry.get("redirect_chain") or []

        return {
            "result_id": str(uuid.uuid4()),
            "title": str(entry.get("title", "") or ""),
            "description": (
                f"HTTP service on {url or host} "
                f"(status {entry.get('status_code', 'unknown')})"
            ),
            "target": host,
            "hostname": host,
            "endpoint": url or host,
            "asset": {
                "asset_type": "url",
                "value": url or host,
            },
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "httpx",
            "discovery_method": "http_probe",
            "parent": target,
            "timestamp": str(
                entry.get("timestamp", datetime.now(UTC).isoformat())
            ),
            # URL / protocol
            "url": url,
            "final_url": entry.get("url", url),
            "scheme": scheme,
            "protocol": scheme.upper() if scheme else "",
            "method": str(entry.get("method", "GET")),
            # IP / port
            "ip": entry.get("ip") or entry.get("host_ip") or "",
            "port": port,
            "cname": entry.get("cname", ""),
            # Response info
            "status_code": entry.get("status_code", 0),
            "status_line": str(entry.get("status_line", "")),
            "content_length": entry.get("content_length", 0),
            "content_type": str(entry.get("content_type") or ct_header or ""),
            "response_time": response_time,
            "body_hash": entry.get("body_hash", ""),
            "response_hash": entry.get("response_hash", ""),
            # Redirects
            "redirect_location": str(entry.get("redirect_location", "")),
            "redirect_chain": redirect_chain,
            # Titles
            "html_title": str(entry.get("title", "") or ""),
            # Technologies
            "technologies": technologies,
            # TLS / SSL
            "tls_version": tls_info.get("version", ""),
            "cipher_suite": tls_info.get("cipher_suite", ""),
            "tls_issuer": tls_info.get("issuer", ""),
            "tls_subject": tls_info.get("subject", ""),
            "tls_sans": tls_info.get("sans", []),
            "tls_expiration": tls_info.get("expiration", ""),
            # Headers
            "headers": headers,
            "raw_headers": str(entry.get("raw_headers", "")),
            # IP info
            "asn": entry.get("asn", ""),
            "is_cdn": entry.get("is_cdn", False),
            # Favicon
            "favicon_hash": entry.get("favicon_hash", ""),
            # Raw
            "raw_httpx_entry": entry,
        }

    # -- persistence --------------------------------------------------
    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist httpx results to the Enumerator database."""
        if self._db is None:
            return 0
        query = "httpx " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="httpx",
            query=query,
            status="running",
        )
        count = 0
        for item in results:
            if not item:
                continue
            host = item.get("target", "") or item.get("hostname", "")
            if not host:
                continue
            raw = {
                "url": item.get("url", ""),
                "final_url": item.get("final_url", ""),
                "scheme": item.get("scheme", ""),
                "method": item.get("method", ""),
                "port": item.get("port", 0),
                "status_code": item.get("status_code", 0),
                "status_line": item.get("status_line", ""),
                "content_length": item.get("content_length", 0),
                "content_type": item.get("content_type", ""),
                "response_time": item.get("response_time", 0),
                "body_hash": item.get("body_hash", ""),
                "response_hash": item.get("response_hash", ""),
                "title": item.get("html_title", ""),
                "technologies": item.get("technologies", []),
                "tls_version": item.get("tls_version", ""),
                "cipher_suite": item.get("cipher_suite", ""),
                "tls_issuer": item.get("tls_issuer", ""),
                "tls_subject": item.get("tls_subject", ""),
                "tls_sans": item.get("tls_sans", []),
                "tls_expiration": item.get("tls_expiration", ""),
                "headers": item.get("headers", {}),
                "redirect_location": item.get("redirect_location", ""),
                "redirect_chain": item.get("redirect_chain", []),
                "cname": item.get("cname", ""),
                "asn": item.get("asn", ""),
                "is_cdn": item.get("is_cdn", False),
                "favicon_hash": item.get("favicon_hash", ""),
                "raw_httpx_entry": item.get("raw_httpx_entry", {}),
            }
            asset_id = self._db.upsert_target(
                program_id, host, "url"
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
                source="httpx",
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
            kind="httpx",
            query=query,
            found=count,
            confidence=self._config.confidence,
        )
        return source_id

    # -- controller: logs ----------------------------------------------
    def get_logs(self) -> list[str]:
        """Return collected httpx scan logs."""
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        """Append a log entry."""
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    # -- discovery helpers --------------------------------------------
    def _discover_httpx_binary(self) -> str | None:
        """Locate the httpx binary via EngineInstaller or system lookup.

        Priority order:
          1. Explicitly configured path
          2. EngineInstaller managed location (engines/httpx/)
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
          3. httpx bundled binary (engines/httpx/httpx.exe)
          4. httpx on PATH (httpx, httpx.exe)
          5. Common install locations
        """
        if self._config and self._config.httpx_binary \
                and Path(self._config.httpx_binary).exists():
            return self._config.httpx_binary

        from ..installer import EngineInstaller
        installer = EngineInstaller()
        managed = installer.locate_binary("httpx")
        if managed and Path(managed).exists():
            return managed

        bundled = self._bundled_httpx_binary()
        if bundled is not None:
            return bundled

        # The Python ``httpx`` package installs its own ``httpx`` console
        # script. Every PATH/common-location candidate is verified against
        # its version banner so the wrong binary is never selected.
        for name in _HTTPX_BINARY_NAMES:
            found = shutil.which(name)
            if found and installer.is_genuine_binary("httpx", found):
                return found

        for location in _HTTPX_COMMON_LOCATIONS:
            if Path(location).exists() and installer.is_genuine_binary(
                "httpx", location
            ):
                return location
        return None

    @staticmethod
    def _project_root() -> Path:
        """Return the Enumerator project root directory."""
        return Path(__file__).resolve().parent.parent.parent.parent

    @staticmethod
    def _bundled_httpx_binary() -> str | None:
        """Return the bundled httpx binary path if it exists."""
        root = HttpxEngine._project_root()
        candidates = [
            root / "engines" / "httpx" / "httpx",
            root / "engines" / "httpx" / "httpx.exe",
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
            f"<HttpxEngine {self.engine_id} "
            f"binary={self._httpx_binary_path} "
            f"status={self.status.value}>"
        )
