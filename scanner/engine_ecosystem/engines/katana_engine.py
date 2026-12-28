"""Katana engine — concrete Engine contract implementation.

Katana is ProjectDiscovery's fast web crawler. Enumerator orchestrates Katana
— it detects/installs it, feeds it live URLs (discovered by httpx), collects
its JSON output, translates results into normalized Enumerator data structures,
and records them into the intelligence layer and database.

Katana is never modified or replaced. All crawling logic runs inside Katana
itself. This module only:

  * detects an installed Katana binary (or documents how to install it)
  * runs Katana as a short-lived CLI process against live URLs
  * parses Katana's JSON output into normalized asset dicts
  * records results into the Enumerator database when a Database handle is
    provided
  * exposes results through the intelligence layer for downstream engines
    (Nuclei, ffuf, OWASP ZAP, ...)

All external-process and network failures are contained so a Katana problem
never crashes Enumerator.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import shutil
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, AsyncGenerator
from urllib.parse import parse_qs, urlparse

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.katana")

# Default Katana binary names / common install locations.
_KATANA_BINARY_NAMES = ["katana", "katana.exe"]
_KATANA_COMMON_LOCATIONS = [
    "/usr/local/bin/katana",
    "/usr/bin/katana",
    "/opt/katana/katana",
    str(Path.home() / "go" / "bin" / "katana"),
    "C:\\Program Files\\katana\\katana.exe",
    "C:\\Program Files (x86)\\katana\\katana.exe",
]

# Default Katana configuration.
_DEFAULT_KATANA_TIMEOUT = 60.0
_DEFAULT_KATANA_DEPTH = 2
_DEFAULT_KATANA_CONCURRENCY = 10
_DEFAULT_KATANA_RATE_LIMIT = 150
_DEFAULT_KATANA_RETRIES = 2


@dataclass
class KatanaEngineConfig:
    """Configuration for the Katana engine."""

    katana_binary: str | None = None
    katana_timeout_seconds: float = _DEFAULT_KATANA_TIMEOUT
    katana_retries: int = _DEFAULT_KATANA_RETRIES
    katana_depth: int = _DEFAULT_KATANA_DEPTH
    katana_concurrency: int = _DEFAULT_KATANA_CONCURRENCY
    katana_rate_limit: int = _DEFAULT_KATANA_RATE_LIMIT
    katana_json: bool = True
    katana_silent: bool = True
    katana_no_hr: bool = True
    katana_forms: bool = True
    katana_javascript: bool = True
    katana_css: bool = True
    katana_images: bool = True
    katana_include_sitemap: bool = True
    katana_include_robots: bool = True
    katana_passive: bool = True
    record_to_db: bool = True
    confidence: float = 0.8

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> KatanaEngineConfig:
        values = config.values or {}
        return cls(
            katana_binary=values.get("katana_binary"),
            katana_timeout_seconds=float(
                values.get("katana_timeout_seconds", _DEFAULT_KATANA_TIMEOUT)
            ),
            katana_retries=int(
                values.get("katana_retries", _DEFAULT_KATANA_RETRIES)
            ),
            katana_depth=int(
                values.get("katana_depth", _DEFAULT_KATANA_DEPTH)
            ),
            katana_concurrency=int(
                values.get("katana_concurrency", _DEFAULT_KATANA_CONCURRENCY)
            ),
            katana_rate_limit=int(
                values.get("katana_rate_limit", _DEFAULT_KATANA_RATE_LIMIT)
            ),
            katana_json=bool(values.get("katana_json", True)),
            katana_silent=bool(values.get("katana_silent", True)),
            katana_no_hr=bool(values.get("katana_no_hr", True)),
            katana_forms=bool(values.get("katana_forms", True)),
            katana_javascript=bool(values.get("katana_javascript", True)),
            katana_css=bool(values.get("katana_css", True)),
            katana_images=bool(values.get("katana_images", True)),
            katana_include_sitemap=bool(
                values.get("katana_include_sitemap", True)
            ),
            katana_include_robots=bool(
                values.get("katana_include_robots", True)
            ),
            katana_passive=bool(values.get("katana_passive", True)),
            record_to_db=bool(values.get("record_to_db", True)),
            confidence=float(values.get("confidence", 0.8)),
        )


class KatanaEngine(Engine):
    output_format = "jsonl"
    """Katana web crawling engine.

    Crawls live web applications discovered by httpx and builds a
    comprehensive map of URLs, endpoints, parameters, forms, JavaScript
    files, assets, and other crawlable resources.

    ``db`` and ``program_id`` are optional. When provided, crawl results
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
        self._config = KatanaEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._katana_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if a Katana binary is discoverable."""
        self._katana_binary_path = self._discover_katana_binary()
        if self._katana_binary_path is None:
            self._health.mark_unhealthy(
                "Katana binary not found",
                binary=None,
                install_hint=(
                    "Install Katana from "
                    "https://github.com/projectdiscovery/katana "
                    "or place katana.exe on PATH."
                ),
            )
            return False
        self._health.mark_healthy(
            "Katana binary found", binary=self._katana_binary_path
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._config = KatanaEngineConfig.from_engine_config(config)
        if self._config.katana_binary:
            self._katana_binary_path = self._config.katana_binary
        elif not self._katana_binary_path:
            self._katana_binary_path = self._discover_katana_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """Katana is CLI-based; start validates the binary path."""
        if not self._katana_binary_path:
            self._katana_binary_path = self._discover_katana_binary()
        if not self._katana_binary_path:
            raise RuntimeError(
                "Katana binary not found; run install_check first"
            )
        self._health.mark_healthy("Katana ready")

    async def health_check(self) -> EngineHealth:
        """Probe Katana via its version flag."""
        if not self._katana_binary_path:
            self._health.mark_unhealthy("Katana not configured")
            return self._health
        try:
            version = await self._run_version()
            if version:
                self._health.mark_healthy(
                    "Katana reachable", katana_version=version
                )
            else:
                self._health.mark_degraded(
                    "Katana reachable but version unknown"
                )
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        """Stop any in-flight Katana process."""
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
        self._health.mark_unhealthy("Katana stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("Katana shut down", errors=[])

    # -- controller: execution ------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        """Run Katana against the context targets (live URLs from httpx).

        Returns an EngineExecutionResult whose raw_results are normalized
        crawl resource dicts. Results are recorded to the database when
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

        if not self._katana_binary_path:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["Katana not installed"],
            )

        program_id = context.program_id or self._program_id
        depth = context.metadata.get("katana_depth", self._config.katana_depth)
        concurrency = context.metadata.get(
            "katana_concurrency", self._config.katana_concurrency
        )

        discovered: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0

        for target in targets:
            try:
                targets_scanned += 1
                target_results = await self._run_katana(
                    target, depth=depth, concurrency=concurrency
                )
                discovered.extend(target_results)
                self._log(
                    f"Katana crawled {len(target_results)} resources "
                    f"from {target}"
                )
            except Exception as exc:
                logger.exception("Katana crawl failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        scope_rules = context.scope if isinstance(context.scope, list) else None
        if scope_rules:
            discovered = self._filter_scope(discovered, scope_rules)

        # Record findings to the database + intelligence layer.
        job_id = None
        if self._db is not None and program_id is not None:
            try:
                job_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record Katana results to DB: %s", exc)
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
                "resources_found": len(discovered),
                "job_id": job_id,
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

        if not self._katana_binary_path:
            self._katana_binary_path = self._discover_katana_binary()
        if not self._katana_binary_path:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0},
            )
            return

        program_id = context.program_id or self._program_id
        depth = context.metadata.get("katana_depth", self._config.katana_depth)
        concurrency = context.metadata.get(
            "katana_concurrency", self._config.katana_concurrency
        )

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
                async for entry in self._run_katana_stream(
                    target, depth=depth, concurrency=concurrency
                ):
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
                    f"Katana crawled resources from {target}"
                )
            except Exception as exc:
                logger.exception("Katana crawl failed for %s: %s", target, exc)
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
        job_id = None
        if self._db is not None and program_id is not None:
            try:
                job_id = await self._record_to_database(
                    targets, discovered, program_id
                )
            except Exception as exc:
                logger.warning("failed to record Katana results to DB: %s", exc)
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
                    "resources_found": len(discovered),
                    "job_id": job_id,
                },
            },
        )

    # -- Katana subprocess helpers ----------------------------------------
    def _build_command(
        self, depth: int = 2, concurrency: int = 10
    ) -> list[str]:
        """Build the Katana command line (URLs are fed via stdin)."""
        cmd = [
            self._katana_binary_path,
            "-d",
            str(depth),
            "-c",
            str(concurrency),
            "-rl",
            str(self._config.katana_rate_limit),
            "-timeout",
            str(int(self._config.katana_timeout_seconds)),
            # Katana's flag is -retry (singular).
            "-retry",
            str(self._config.katana_retries),
            # Do not emit request/response bodies: crawler pages can be
            # megabytes and the normalizer keeps only headers and metadata.
            "-or",
            "-ob",
        ]
        if self._config.katana_json:
            cmd.append("-j")
        if self._config.katana_silent:
            cmd.append("-silent")
        if self._config.katana_forms:
            # -fx extracts form/input/textarea/select elements as JSONL.
            cmd.append("-fx")
        if self._config.katana_javascript:
            # -jc parses endpoints inside JavaScript files.
            cmd.append("-jc")
        if self._config.katana_css or self._config.katana_images:
            # Static assets are filtered out by default; -ndef disables that
            # default extension filter so CSS/image URLs reach the GUI.
            cmd.append("-ndef")
        if (self._config.katana_include_sitemap
                and self._config.katana_include_robots):
            cmd.extend(["-kf", "all"])
        elif self._config.katana_include_robots:
            cmd.extend(["-kf", "robotstxt"])
        elif self._config.katana_include_sitemap:
            cmd.extend(["-kf", "sitemapxml"])
        return cmd

    async def _run_version(self) -> str | None:
        """Return Katana's version string, or None if unavailable."""
        if not self._katana_binary_path:
            return None
        try:
            proc = await asyncio.create_subprocess_exec(
                self._katana_binary_path,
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
            # Katana version output contains: "Current version: v1.9.0"
            match = re.search(r"Current version:\s*v?([\d.]+)", text)
            if match:
                return match.group(1)
            return text or None
        except Exception:
            return None

    async def _run_katana(self, target: str, depth: int = 2, concurrency: int = 10) -> list[dict[str, Any]]:
        """Run Katana against one target URL and return normalized results."""
        cmd = self._build_command(depth=depth, concurrency=concurrency)
        self._log(
            f"Running Katana: {' '.join(cmd)} stdin=<{target}>"
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Katana binary not executable: {exc}"
            ) from exc

        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(input=target.encode("utf-8")),
                timeout=self._config.katana_timeout_seconds,
            )
        except TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"Katana crawl timed out for {target} after "
                f"{self._config.katana_timeout_seconds}s"
            )

        if proc.returncode not in (0, None):
            stderr_text = ""
            if stderr:
                try:
                    stderr_text = stderr.decode("utf-8", errors="replace")[:2000]
                except Exception:
                    stderr_text = "<unreadable>"
            raise RuntimeError(
                f"Katana exited with code {proc.returncode}: "
                f"{stderr_text}"
            )

        results: list[dict[str, Any]] = []
        if stdout:
            for entry in self._run_parser(
                    stdout.decode("utf-8", errors="replace")):
                normalized = self._normalize_entry(entry, target)
                if normalized:
                    results.append(normalized)

        if stderr:
            self._log(
                f"Katana stderr for {target}: "
                f"{stderr.decode('utf-8', errors='replace')[:500]}"
            )

        return results

    async def _run_katana_stream(self, target: str, depth: int = 2, concurrency: int = 10) -> AsyncGenerator[dict[str, Any], None]:
        """Run Katana against one target URL and yield normalized results incrementally."""
        cmd = self._build_command(depth=depth, concurrency=concurrency)
        self._log(
            f"Running Katana: {' '.join(cmd)} stdin=<{target}>"
        )

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"Katana binary not executable: {exc}"
            ) from exc

        # Feed target to katana via stdin
        try:
            if proc.stdin is not None:
                proc.stdin.write(target.encode("utf-8") + b"\n")
                await proc.stdin.drain()
                proc.stdin.close()
        except Exception:
            pass

        stderr_data = ""
        try:
            async for line in proc.stdout:
                raw = (line or b"").decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                # Katana -j emits one JSON object per line
                if raw.startswith("{"):
                    try:
                        obj = json.loads(raw)
                        normalized = self._normalize_entry(obj, target)
                        if normalized:
                            yield normalized
                    except (json.JSONDecodeError, Exception):
                        # skip malformed lines; never abort the scan
                        pass
            # Collect stderr after stdout is exhausted
            if proc.stderr is not None:
                stderr = await asyncio.wait_for(
                    proc.stderr.read(), timeout=5.0
                )
                stderr_data = stderr.decode("utf-8", errors="replace")
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise TimeoutError(
                f"Katana crawl timed out for {target} after "
                f"{self._config.katana_timeout_seconds}s"
            )
        except Exception as exc:
            logger.exception("Katana stream failed for %s: %s", target, exc)
            raise
        finally:
            with contextlib.suppress(Exception):
                await proc.wait()

        # Report non-zero exit code matching execute() behavior
        rc = proc.returncode
        if rc not in (0, None):
            stderr_text = stderr_data[:2000] if stderr_data else ""
            raise RuntimeError(
                f"Katana exited with code {rc}: {stderr_text}"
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
        """Convert a raw Katana JSON line into a normalized dict.

        Katana v1.x JSON output fields include: url, method, scheme, host,
        port, path, raw_url, status_code, content_type, content_length,
        response_time, body_hash, headers, ext, depth, source, etc.
        """
        # Katana v1.x JSONL output nests fields under request/response:
        #   {"request": {"method", "endpoint", "source", ...},
        #    "response": {"status_code", "headers", "content_length", ...}}
        # Older output (and tests) use a flat entry; support both shapes.
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        if not isinstance(request, dict):
            request = {}
        if not isinstance(response, dict):
            response = {}
        url = str(
            entry.get("url") or entry.get("raw_url")
            or request.get("endpoint") or request.get("url") or ""
        )
        if not url:
            return {}

        parsed = urlparse(url)
        host = str(entry.get("host", "") or "").strip().lower().rstrip(".")
        if not host:
            host = (parsed.hostname or "").strip().lower().rstrip(".")

        headers = entry.get("headers") or response.get("headers") or {}
        if not isinstance(headers, dict):
            headers = {}
        ct_header = ""
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                ct_header = str(value or "")
                break

        method = str(entry.get("method") or request.get("method") or "GET")
        scheme = str(entry.get("scheme") or parsed.scheme or "")
        try:
            port = int(entry.get("port") or parsed.port or 0)
        except (TypeError, ValueError):
            port = 0
        path = str(entry.get("path") or parsed.path or "")
        ext = str(entry.get("ext") or "")
        if not ext and path and "." in path.rsplit("/", 1)[-1]:
            ext = path.rsplit(".", 1)[-1]
        depth_raw = entry.get("depth", 0)
        try:
            depth = int(depth_raw)
        except (TypeError, ValueError):
            depth = 0

        source = str(
            entry.get("source") or request.get("source")
            or request.get("tag") or ""
        )
        status_raw = (entry.get("status_code")
                      or response.get("status_code") or 0)
        try:
            status_code = int(status_raw)
        except (TypeError, ValueError):
            status_code = 0

        content_type = str(entry.get("content_type") or ct_header or "")
        length_raw = (entry.get("content_length")
                      or response.get("content_length") or 0)
        try:
            content_length = int(length_raw)
        except (TypeError, ValueError):
            content_length = 0

        response_time = entry.get("response_time", 0)
        try:
            response_time = float(response_time)
        except (TypeError, ValueError):
            response_time = 0.0

        body_hash = str(entry.get("body_hash")
                        or response.get("body_hash") or "")
        timestamp = str(entry.get("timestamp", datetime.now(UTC).isoformat()))

        # Determine resource type from extension / content type
        resource_type = self._classify_resource(ext, content_type, path)

        # Determine if this is an API endpoint, form, JS file, etc.
        discovery_method = self._classify_discovery(source, method, resource_type)

        # Katana -fx emits extracted forms under response.forms:
        #   [{"method", "action", "enctype", "parameters": [names]}]
        raw_forms = response.get("forms") or entry.get("forms") or []
        forms: list[dict[str, Any]] = []
        if isinstance(raw_forms, list):
            for form in raw_forms:
                if not isinstance(form, dict):
                    continue
                raw_fields = form.get("parameters") or form.get("fields") or []
                if not isinstance(raw_fields, list):
                    raw_fields = []
                forms.append({
                    "method": str(form.get("method") or "GET").upper(),
                    "action": str(form.get("action") or url),
                    "enctype": str(form.get("enctype") or ""),
                    "fields": [str(f) for f in raw_fields if f],
                })

        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Crawled: {url}",
            "description": (
                f"Katana discovered {resource_type} at {url} "
                f"(method: {method}, status: {status_code})"
            ),
            "target": host,
            "endpoint": url,
            "asset": {
                "asset_type": "url",
                "value": url,
            },
            "severity": "info",
            "confidence": "high",
            "confidence_score": self._config.confidence,
            "source_engine": "katana",
            "discovery_method": discovery_method,
            "parent": target,
            "timestamp": timestamp,
            # URL / protocol
            "url": url,
            "raw_url": str(entry.get("raw_url", "") or ""),
            "scheme": scheme,
            "protocol": scheme.upper() if scheme else "",
            "method": method,
            # IP / port
            "port": port,
            # Path / resource
            "path": path,
            "extension": ext,
            "resource_type": resource_type,
            "depth": depth,
            # Response info
            "status_code": status_code,
            "content_type": content_type,
            "content_length": content_length,
            "response_time": response_time,
            "body_hash": body_hash,
            # Headers
            "headers": headers,
            # Source
            "source": source,
            # Discovery classification
            "is_form": method.upper() in ("POST", "PUT", "PATCH")
            or "form" in source.lower(),
            "forms": forms,
            "is_api_endpoint": resource_type == "api"
            or "/api/" in url.lower()
            or url.lower().endswith((".json", ".graphql")),
            "is_javascript": resource_type == "javascript",
            "is_css": resource_type == "css",
            "is_image": resource_type == "image",
            "is_document": resource_type == "document",
            # Raw
            "raw_katana_entry": entry,
        }

    @staticmethod
    def _classify_resource(ext: str, content_type: str, path: str) -> str:
        """Classify a crawled resource by extension, content type, or path."""
        ext = ext.lower().lstrip(".")
        ct = content_type.lower()

        if ext in ("js",) or "javascript" in ct:
            return "javascript"
        if ext in ("css",) or "text/css" in ct:
            return "css"
        if ext in ("png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp"):
            return "image"
        if ext in ("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt",
                   "zip", "tar", "gz", "rar", "7z", "csv", "xml", "json"):
            return "document"
        if "/api/" in path.lower() or "graphql" in ct:
            return "api"
        if ext in ("html", "htm") or "text/html" in ct:
            return "page"
        return "url"

    @staticmethod
    def _classify_discovery(source: str, method: str, resource_type: str) -> str:
        """Classify how the resource was discovered."""
        src = source.lower()
        if "form" in src:
            return "form"
        if "js" in src or resource_type == "javascript":
            return "javascript"
        if "sitemap" in src:
            return "sitemap"
        if "robots" in src:
            return "robots_txt"
        if method.upper() in ("POST", "PUT", "PATCH"):
            return "form_submission"
        return "link"

    # -- persistence --------------------------------------------------
    async def _record_to_database(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> int:
        """Persist Katana results to crawl tables (Attack Surface > Crawler).

        Creates a crawl job, records each crawled URL, and stores parameters
        and forms against their parent URLs. Also records to the intelligence
        layer so results remain visible across the application.
        """
        if self._db is None:
            return 0
        query = "katana " + " ".join(targets)

        # Create a crawl job for this run (Attack Surface > Crawler > Jobs).
        job_id = self._db.create_crawl_job(
            program_id=program_id,
            seed=targets[0] if targets else "",
            config={
                "engine": "katana",
                "targets": targets,
                "depth": self._config.katana_depth,
                "concurrency": self._config.katana_concurrency,
            },
            status="running",
        )

        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind="katana",
            query=query,
            status="running",
        )
        count = 0
        params_count = 0
        forms_count = 0
        for item in results:
            if not item:
                continue
            url = item.get("endpoint", "") or item.get("url", "")
            if not url:
                continue

            # Record the crawled URL (Attack Surface > Crawler > URLs).
            url_id = self._db.record_crawl_url(
                job_id=job_id,
                url=url,
                method=item.get("method", "GET"),
                status=item.get("status_code", 0),
                content_type=item.get("content_type", ""),
                depth=item.get("depth", 0),
                discovered_from=item.get("source", "link"),
                body_sha256=item.get("body_hash", ""),
                body_size=item.get("content_length", 0),
                request_headers=item.get("headers", {}),
                response_headers=item.get("headers", {}),
            )

            # Also register as an Endpoint (Attack Surface > Crawler >
            # Endpoints) so the crawler module's endpoint listing shows it.
            parsed = urlparse(url)
            self._db.add_endpoint(
                program_id=program_id,
                method=item.get("method", "GET"),
                path=parsed.path or "/",
                auth="unknown",
                response_types=[item.get("content_type", "")] if item.get("content_type") else [],
                source="katana",
                web_url_id=None,
            )

            # Record parameters for URLs that have query strings
            # (Attack Surface > Crawler > Parameters).
            raw_url = item.get("raw_url", "") or item.get("url", "")
            if "?" in raw_url:
                parsed_q = urlparse(raw_url)
                for name, values in parse_qs(parsed_q.query).items():
                    if values:
                        self._db.record_crawl_param_for_url(
                            job_id=job_id,
                            url=url,
                            name=name,
                            location="query",
                            value_sample=values[0],
                        )
                        # Also register as a Parameter for the crawler
                        # module's parameter listing.
                        self._db.add_parameter(
                            program_id=program_id,
                            name=name,
                            location="query",
                            value_sample=values[0],
                            source="katana",
                            crawl_url_id=url_id,
                        )
                        params_count += 1

            # Record forms for POST/PUT/PATCH submissions
            # (Attack Surface > Crawler > Forms).
            if item.get("is_form"):
                self._db.record_crawl_form_for_url(
                    job_id=job_id,
                    url=url,
                    action=url,
                    method=item.get("method", "POST"),
                    fields=[],
                )
                forms_count += 1

            # Forms extracted by Katana (-fx) from the page itself: record
            # each one with its field names so the Crawler > Forms tab and
            # the Parameters tab show real form data.
            for form in item.get("forms") or []:
                if not isinstance(form, dict):
                    continue
                fields = [str(f) for f in (form.get("fields") or []) if f]
                self._db.record_crawl_form_for_url(
                    job_id=job_id,
                    url=url,
                    action=str(form.get("action") or url),
                    method=str(form.get("method") or "POST"),
                    fields=fields,
                )
                forms_count += 1
                for fname in fields:
                    self._db.add_parameter(
                        program_id=program_id,
                        name=fname,
                        location="form",
                        value_sample="",
                        source="katana",
                        crawl_url_id=url_id,
                    )
                    params_count += 1

            # Also record to intelligence layer for cross-module visibility.
            raw = {
                "url": item.get("url", ""),
                "raw_url": raw_url,
                "scheme": item.get("scheme", ""),
                "method": item.get("method", ""),
                "path": item.get("path", ""),
                "extension": item.get("extension", ""),
                "resource_type": item.get("resource_type", ""),
                "depth": item.get("depth", 0),
                "status_code": item.get("status_code", 0),
                "content_type": item.get("content_type", ""),
                "content_length": item.get("content_length", 0),
                "response_time": item.get("response_time", 0),
                "body_hash": item.get("body_hash", ""),
                "headers": item.get("headers", {}),
                "source": item.get("source", ""),
                "is_form": item.get("is_form", False),
                "is_api_endpoint": item.get("is_api_endpoint", False),
                "is_javascript": item.get("is_javascript", False),
                "is_css": item.get("is_css", False),
                "is_image": item.get("is_image", False),
                "job_id": job_id,
                "url_id": url_id,
                "timestamp": item.get("timestamp", ""),
                "raw_katana_entry": item.get("raw_katana_entry", {}),
            }
            asset_id = self._db.upsert_target(
                program_id, url, "url"
            )
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=url,
                confidence=self._config.confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=url,
                kind="recon",
                source="katana",
                confidence=int(self._config.confidence * 100),
                data=raw,
            )
            count += 1

        self._db.update_crawl_job(
            job_id=job_id,
            status="completed",
            stats={"pages": count, "urls": count,
                   "params": params_count, "forms": forms_count},
        )
        self._db.finish_recon_source(
            source_id=source_id,
            status="completed",
            result_count=count,
        )

        self._audit().write(
            "crawl_job",
            engine="katana",
            query=query,
            found=count,
            confidence=self._config.confidence,
        )
        return job_id

    # -- controller: logs ----------------------------------------------
    def get_logs(self) -> list[str]:
        """Return collected Katana scan logs."""
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        """Append a log entry."""
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    # -- discovery helpers ---------------------------------------------
    def _discover_katana_binary(self) -> str | None:
        """Locate the Katana binary via EngineInstaller or system lookup."""
        if self._config and self._config.katana_binary \
                and Path(self._config.katana_binary).exists():
            return self._config.katana_binary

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
        managed = installer.locate_binary("katana")
        if managed and Path(managed).exists():
            return managed

        # Check engines/katana/ directory (bundled binary)
        bundled = self._bundled_katana_binary()
        if bundled is not None:
            return bundled

        # Fallback to PATH
        for name in _KATANA_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found

        # Common install locations
        for loc in _KATANA_COMMON_LOCATIONS:
            if Path(loc).exists():
                return loc

        return None

    def _bundled_katana_binary(self) -> str | None:
        """Return the bundled Katana binary path if it exists."""
        root = Path(__file__).resolve().parent.parent.parent.parent
        candidates = [
            root / "engines" / "katana" / "katana",
            root / "engines" / "katana" / "katana.exe",
        ]
        for cand in candidates:
            if cand.exists():
                return str(cand)
        return None

    def _audit(self):
        from ...core.audit import AuditLog
        return AuditLog(
            self.config.values.get("audit_log", "reports/audit.jsonl")
            if self.config.values else "reports/audit.jsonl"
        )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (
            f"<KatanaEngine {self.engine_id} "
            f"binary={self._katana_binary_path} "
            f"status={self.status.value}>"
        )
