"""Shared base for external command-line engine adapters.

Each concrete adapter supplies:

* ``key`` — catalog engine id and metadata prefix;
* ``binary_names`` — executable names used for discovery;
* ``_collect(targets, context)`` — run the tool and return normalized dicts;
* ``_persist(targets, results, program_id)`` — store normalized results.

The base class implements the :class:`Engine` lifecycle, managed-binary
discovery (via :class:`EngineInstaller`), subprocess execution with timeouts,
scope filtering, streaming, and audit logging.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.cli")


def host_from(value: str) -> str:
    """Extract a lowercase hostname from a URL, host, or host:port."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlparse(text).hostname or "").strip().lower().rstrip(".")
        except Exception:
            return ""
    head = text.split("/")[0]
    if ":" in head and head.count(":") == 1:
        head = head.split(":")[0]
    return head.strip().lower().rstrip(".")


class ExternalCliEngine(Engine):
    """Base class for subprocess-backed engine adapters."""

    key: str = ""
    binary_names: tuple[str, ...] = ()
    version_args: tuple[str, ...] = ("-version",)
    default_timeout_seconds: float = 300.0
    # Output format priority: JSONL > JSON > XML > TEXT
    output_format: str = "text"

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
        self._values: dict[str, Any] = dict((self.config.values or {}))
        self._db = db
        self._program_id = program_id
        self._binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._scan_logs: list[str] = []

    # -- config helpers --------------------------------------------------
    def _value(self, name: str, default: Any = None) -> Any:
        return self._values.get(name, default)

    def _float(self, name: str, default: float) -> float:
        try:
            return float(self._values.get(name, default))
        except (TypeError, ValueError):
            return default

    def _int(self, name: str, default: int) -> int:
        try:
            return int(self._values.get(name, default))
        except (TypeError, ValueError):
            return default

    def _bool(self, name: str, default: bool) -> bool:
        value = self._values.get(name, default)
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)

    # -- lifecycle -------------------------------------------------------
    async def install_check(self) -> bool:
        self._binary_path = self._discover_binary()
        if not self._binary_path:
            self._health.mark_unhealthy(
                f"{self.key} binary not found",
                binary=None,
                install_hint=(
                    f"Install {self.key} or configure {self.key}_binary."
                ),
            )
            return False
        self._health.mark_healthy(
            f"{self.key} binary found", binary=self._binary_path
        )
        return True

    async def configure(self, config: EngineConfig) -> None:
        self.config = config
        self._values = dict(config.values or {})
        explicit = self._values.get(f"{self.key}_binary")
        if explicit and Path(str(explicit)).exists():
            self._binary_path = str(explicit)
        else:
            self._binary_path = self._discover_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        if not self._binary_path:
            self._binary_path = self._discover_binary()
        if not self._binary_path:
            raise RuntimeError(
                f"{self.key} binary not found; run install_check first"
            )
        self._health.mark_healthy(f"{self.key} ready")

    async def health_check(self) -> EngineHealth:
        if not self._binary_path:
            self._health.mark_unhealthy(f"{self.key} not configured")
            return self._health
        try:
            rc, out, err = await self._run_command(
                [self._binary_path, *self.version_args], timeout=30.0
            )
            text = (out or err or "").strip()
            if text:
                self._health.mark_healthy(
                    f"{self.key} reachable", version=text.splitlines()[0][:120]
                )
            else:
                self._health.mark_degraded(
                    f"{self.key} reachable but version unknown",
                    exit_code=rc,
                )
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def stop(self, timeout_seconds: int = 30) -> None:
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(
                    self._process.wait(), timeout=timeout_seconds
                )
            except TimeoutError:
                with contextlib.suppress(Exception):
                    self._process.kill()
            except Exception:
                pass
            self._process = None
        self._health.mark_unhealthy(f"{self.key} stopped")

    async def shutdown(self) -> None:
        await self.stop()
        self._health.mark_unhealthy(f"{self.key} shut down", errors=[])

    # -- execution -------------------------------------------------------
    async def execute(
        self, context: EngineExecutionContext
    ) -> EngineExecutionResult:
        started_at = datetime.now(UTC)
        targets = [
            str(t).strip() for t in (context.targets or [])
            if str(t or "").strip()
        ]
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
                errors=[f"{self.key} not installed"],
            )

        program_id = context.program_id or self._program_id
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        try:
            results, errors, scanned = await self._collect(targets, context)
        except Exception as exc:
            logger.exception("%s execution failed: %s", self.key, exc)
            errors.append(str(exc))

        scope_rules = context.scope if isinstance(context.scope, list) else None
        results = self._filter_scope(results, scope_rules)

        metrics: dict[str, Any] = {"results": len(results)}
        if (
            self._db is not None
            and program_id is not None
            and self._bool("record_to_db", True)
        ):
            try:
                metrics.update(
                    self._persist(targets, results, program_id) or {}
                )
            except Exception as exc:
                logger.warning(
                    "failed to record %s results to DB: %s", self.key, exc
                )
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        if not errors:
            status = "completed"
        elif results:
            status = "partial"
        else:
            status = "failed"
        return EngineExecutionResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            duration_ms=(completed_at - started_at).total_seconds() * 1000,
            targets_scanned=scanned,
            raw_results=results,
            errors=errors,
            metrics=metrics,
        )

    async def execute_stream(self, context: EngineExecutionContext):
        started_at = datetime.now(UTC)
        targets = [
            str(t).strip() for t in (context.targets or [])
            if str(t or "").strip()
        ]
        if not targets:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0},
            )
            return
        if not self._binary_path:
            self._binary_path = self._discover_binary()
        if not self._binary_path:
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=0,
                kind="status",
                data={"status": "failed", "targets_scanned": 0},
            )
            return

        program_id = context.program_id or self._program_id
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        scanned = 0
        sequence = 0

        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=sequence,
            kind="status",
            data={"status": "running", "targets_scanned": 0},
        )

        try:
            async for item in self._collect_stream(targets, context):
                results.append(item)
                sequence += 1
                yield StreamResult(
                    execution_id=context.execution_id,
                    engine_id=self.engine_id,
                    sequence=sequence,
                    kind="finding",
                    data=item,
                )
            scanned = len(targets)
        except Exception as exc:
            logger.exception("%s execution failed: %s", self.key, exc)
            errors.append(str(exc))
            sequence += 1
            yield StreamResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                sequence=sequence,
                kind="log",
                data={"error": str(exc)},
            )

        scope_rules = context.scope if isinstance(context.scope, list) else None
        results = self._filter_scope(results, scope_rules)

        metrics: dict[str, Any] = {"results": len(results)}
        if (
            self._db is not None
            and program_id is not None
            and self._bool("record_to_db", True)
        ):
            try:
                metrics.update(
                    self._persist(targets, results, program_id) or {}
                )
            except Exception as exc:
                logger.warning(
                    "failed to record %s results to DB: %s", self.key, exc
                )
                errors.append(f"database: {exc}")

        completed_at = datetime.now(UTC)
        if not errors:
            status = "completed"
        elif results:
            status = "partial"
        else:
            status = "failed"
        yield StreamResult(
            execution_id=context.execution_id,
            engine_id=self.engine_id,
            sequence=sequence + 1,
            kind="status",
            data={
                "status": status,
                "targets_scanned": scanned,
                "metrics": metrics,
            },
        )

    async def _collect(
        self, targets: list[str], context: EngineExecutionContext
    ) -> tuple[list[dict[str, Any]], list[str], int]:
        raise NotImplementedError

    async def _collect_stream(
        self, targets: list[str], context: EngineExecutionContext
    ):
        """Async generator yielding normalized results incrementally.

        Default implementation calls :meth:`_collect` and yields its
        results one at a time (backward compatible). Engines that support
        true streaming (e.g. nuclei) override this to yield results as
        they arrive from the subprocess.
        """
        results, _errors, _scanned = await self._collect(targets, context)
        for item in results:
            yield item

    def _persist(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> dict[str, Any]:
        return {}

    # -- subprocess helper ----------------------------------------------
    async def _run_command(
        self,
        args: list[str],
        *,
        stdin_data: str | None = None,
        timeout: float | None = None,
    ) -> tuple[int, str, str]:
        timeout = float(timeout or self.default_timeout_seconds)
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None
            else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        self._process = proc
        try:
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(
                    input=stdin_data.encode("utf-8")
                    if stdin_data is not None else None
                ),
                timeout=timeout,
            )
        except TimeoutError:
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            out_b = b""
            err_b = b""
            with contextlib.suppress(Exception):
                out_b = await asyncio.wait_for(
                    proc.stdout.read(), timeout=5.0
                )
            with contextlib.suppress(Exception):
                err_b = await asyncio.wait_for(
                    proc.stderr.read(), timeout=5.0
                )
            self._log(
                f"{self.key} timed out after {int(timeout)}s; "
                "returning partial output"
            )
            return (
                -1,
                (out_b or b"").decode("utf-8", errors="replace"),
                (err_b or b"").decode("utf-8", errors="replace"),
            )
        finally:
            self._process = None
        return (
            int(proc.returncode if proc.returncode is not None else -1),
            (out_b or b"").decode("utf-8", errors="replace"),
            (err_b or b"").decode("utf-8", errors="replace"),
        )

    # -- discovery -------------------------------------------------------
    def _discover_binary(self) -> str | None:
        explicit = self._values.get(f"{self.key}_binary")
        if explicit and Path(str(explicit)).exists():
            return str(explicit)
        try:
            from ..installer import EngineInstaller

            managed = EngineInstaller().locate_binary(self.key)
            if managed and Path(managed).exists():
                return managed
        except Exception:
            pass
        root = Path(__file__).resolve().parent.parent.parent.parent
        for name in self.binary_names:
            cand = root / "engines" / self.key / name
            if cand.exists():
                return str(cand)
        for name in self.binary_names:
            found = shutil.which(name)
            if found:
                return found
        for name in self.binary_names:
            for location in (
                Path("/usr/local/bin") / name,
                Path("/usr/bin") / name,
                Path.home() / "go" / "bin" / name,
            ):
                if location.exists():
                    return str(location)
        return None

    # -- scope / logging / persistence helpers --------------------------
    def _filter_scope(
        self,
        items: list[dict[str, Any]],
        scope_rules: list[dict] | None,
    ) -> list[dict[str, Any]]:
        if not scope_rules:
            return items
        from ...core.scope import ProgramScope

        scope = ProgramScope.from_rules(scope_rules)
        kept: list[dict[str, Any]] = []
        for item in items:
            if not item:
                continue
            host = str(item.get("scope_host") or "").strip()
            if not host:
                host = host_from(
                    str(
                        item.get("target")
                        or item.get("host")
                        or item.get("url")
                        or item.get("endpoint")
                        or ""
                    )
                )
            if not host or scope.is_in_scope(host):
                kept.append(item)
        return kept

    def _log(self, message: str) -> None:
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    def get_logs(self) -> list[str]:
        return list(self._scan_logs)

    def _audit(self) -> Any:
        from ...core.audit import AuditLog

        return AuditLog(
            str(self._values.get("audit_log", "reports/audit.jsonl"))
        )

    def _base_result(
        self,
        *,
        title: str,
        description: str,
        target: str,
        endpoint: str,
        asset_type: str = "subdomain",
        scope_host: str = "",
        severity: str = "info",
        confidence_label: str = "medium",
    ) -> dict[str, Any]:
        return {
            "result_id": str(uuid.uuid4()),
            "title": title,
            "description": description,
            "target": target,
            "endpoint": endpoint,
            "scope_host": scope_host or target,
            "asset": {"asset_type": asset_type, "value": target},
            "severity": severity,
            "confidence": confidence_label,
            "confidence_score": self._float("confidence", 0.75),
            "source_engine": self.key,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def _persist_host_discovery(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
        *,
        discovery_method: str = "passive_recon",
    ) -> dict[str, Any]:
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.75)
        query = f"{self.key} " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind=self.key,
            query=query,
            status="running",
        )
        count = 0
        for item in results:
            host = str(item.get("target") or "").strip().lower().rstrip(".")
            if not host:
                continue
            raw = {
                "source": self.key,
                "parent": item.get("parent", ""),
                "discovery_method": item.get("discovery_method",
                                             discovery_method),
                "timestamp": item.get("timestamp", ""),
                f"raw_{self.key}_entry": item.get(
                    f"raw_{self.key}_entry", {}
                ),
            }
            asset_id = self._db.upsert_target(program_id, host, "subdomain")
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=host,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=host,
                kind="recon",
                source=self.key,
                confidence=int(confidence * 100),
                data=raw,
            )
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "recon_source",
            kind=self.key,
            query=query,
            found=count,
            confidence=confidence,
        )
        return {"source_id": source_id, "recorded": count}

    def _persist_url_history(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
    ) -> dict[str, Any]:
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.7)
        query = f"{self.key} " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind=self.key,
            query=query,
            status="running",
        )
        count = 0
        param_count = 0
        for item in results:
            url = str(item.get("url") or item.get("endpoint") or "").strip()
            if not url:
                continue
            host = str(item.get("scope_host") or "") or host_from(url)
            parsed = urlparse(url)
            qparams = parse_qs(parsed.query)
            names = list(qparams)
            try:
                self._db.add_web_url(
                    program_id,
                    url,
                    method=str(item.get("method") or "GET"),
                    status=int(item.get("status_code") or 0),
                    content_type=str(item.get("content_type") or ""),
                    depth=0,
                    params=names,
                    forms=[],
                    headers={},
                    source=self.key,
                )
            except Exception as exc:
                logger.debug("add_web_url failed: %s", exc)
            for name, values in qparams.items():
                try:
                    self._db.record_web_parameter(
                        program_id,
                        host,
                        url,
                        "GET",
                        name,
                        "query",
                        "other",
                        sample=(values[0] if values else "")[:200],
                        source=self.key,
                    )
                    param_count += 1
                except Exception as exc:
                    logger.debug("record_web_parameter failed: %s", exc)
            if host:
                try:
                    self._db.record_intel(
                        program_id=program_id,
                        asset_value=host,
                        kind="recon",
                        source=self.key,
                        confidence=int(confidence * 100),
                        data={
                            "url": url,
                            "status_code": item.get("status_code", 0),
                            "content_type": item.get("content_type", ""),
                            "provider": item.get("provider", ""),
                            "source_engine": self.key,
                        },
                    )
                except Exception as exc:
                    logger.debug("record_intel failed: %s", exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            "url_history",
            kind=self.key,
            query=query,
            found=count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "parameters": param_count,
        }

    def _url_history_result(
        self,
        url: str,
        *,
        status_code: int = 0,
        content_type: str = "",
        provider: str = "",
        raw: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        host = host_from(url)
        return {
            "result_id": str(uuid.uuid4()),
            "title": f"Historical URL: {url}",
            "description": f"URL discovered by {self.key} for {host}",
            "target": host or url,
            "endpoint": url,
            "url": url,
            "method": "GET",
            "scope_host": host,
            "asset": {"asset_type": "url", "value": url},
            "severity": "info",
            "confidence": "medium",
            "confidence_score": self._float("confidence", 0.7),
            "status_code": status_code,
            "content_type": content_type,
            "provider": provider,
            "source_engine": self.key,
            "discovery_method": "url_history",
            "timestamp": datetime.now(UTC).isoformat(),
            f"raw_{self.key}_entry": raw or {},
        }

    async def _run_version(self) -> str | None:
        if not self._binary_path:
            return None
        try:
            _rc, out, err = await self._run_command(
                [self._binary_path, *self.version_args], timeout=30.0
            )
            text = (out or err or "").strip()
            return text or None
        except Exception:
            return None
