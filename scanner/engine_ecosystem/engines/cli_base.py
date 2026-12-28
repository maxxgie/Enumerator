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
import os
import contextlib
import hashlib
import json
import logging
import shutil
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from ...core.db import Database
from ...core.hostname import valid_hostname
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


PORT_SERVICE_FALLBACK: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 179: "bgp", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 636: "ldaps",
    993: "imaps", 995: "pop3s", 1080: "socks", 1433: "ms-sql-s",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 2375: "docker",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    9200: "elasticsearch", 27017: "mongodb",
}


def service_for_port(port: int) -> str:
    """Return a well-known service name for a port, or ``unknown``."""
    return PORT_SERVICE_FALLBACK.get(int(port or 0), "unknown")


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
        if not self._resolve_binary():
            self._health.mark_unhealthy(
                f"{self.key} binary not found",
                binary=None,
                install_hint=(
                    f"Install {self.key} or configure {self.key}_binary."
                ),
            )
            return False
        self._health.mark_healthy(
            f"{self.key} binary found", binary=self._resolve_binary()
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
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
            raise RuntimeError(
                f"{self.key} binary not found; run install_check first"
            )
        self._health.mark_healthy(f"{self.key} ready")

    async def health_check(self) -> EngineHealth:
        if not self._resolve_binary():
            self._health.mark_unhealthy(f"{self.key} not configured")
            return self._health
        try:
            rc, out, err = await self._run_command(
                [self._resolve_binary(), *self.version_args], timeout=30.0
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
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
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
        if not self._resolve_binary():
            self._binary_path = self._discover_binary()
        if not self._resolve_binary():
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
        # Request binary via EngineManager (dynamic discovery).
        try:
            from .. import manager as _manager_mod
            _mgr = getattr(self, "_manager", None) or getattr(self, "engine_manager", None) or getattr(self, "manager", None)
            if _mgr is None:
                _mgr = _manager_mod.EngineManager()
            _resolved = _mgr.get_binary(self.engine_id or self.key)
            if _resolved:
                return _resolved
        except Exception:
            pass
        try:
            from ..installer import EngineInstaller

            managed = EngineInstaller().locate_binary(self.key)
            if managed and Path(managed).exists():
                return managed
        except Exception:
            pass
        root = Path(__file__).resolve().parent.parent.parent.parent
        _names = list(self.binary_names)
        if os.name == "nt":
            for _n in list(self.binary_names):
                if not str(_n).lower().endswith(".exe"):
                    _names.append(f"{_n}.exe")
        for name in _names:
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

    def _persist_port_scan(
        self,
        targets: list[str],
        results: list[dict[str, Any]],
        program_id: int,
        *,
        discovery_method: str = "port_scan",
    ) -> dict[str, Any]:
        """Persist normalized host/port results like Nmap and Naabu."""
        if self._db is None:
            return {}
        confidence = self._float("confidence", 0.9)
        query = f"{self.key} " + " ".join(targets)
        source_id = self._db.create_recon_source(
            program_id=program_id,
            kind=self.key,
            query=query,
            status="running",
        )
        count = 0
        port_count = 0
        for item in results:
            name = str(item.get("target") or "").strip().lower()
            if not name:
                continue
            ip = str(item.get("ip") or "")
            ports = [int(p) for p in (item.get("open_ports") or [])]
            services = [str(s) for s in (item.get("services") or [])]
            raw = {
                "kind": self.key,
                "ip": ip,
                "ports": ports,
                "services": services,
                "port_details": item.get("port_details", []),
                "source_engine": self.key,
            }
            asset_id = None
            try:
                target_type = (
                    "subdomain"
                    if valid_hostname(name) and not self._is_ip(name)
                    else "ip"
                )
                asset_id = self._db.upsert_target(
                    program_id, name, target_type
                )
            except Exception as exc:
                logger.debug("%s upsert_target failed: %s", self.key, exc)
            self._db.record_recon_result(
                source_id=source_id,
                asset_value=name,
                confidence=confidence,
                raw=raw,
                asset_id=asset_id,
            )
            self._db.record_intel(
                program_id=program_id,
                asset_value=name,
                kind="recon",
                source=self.key,
                confidence=int(confidence * 100),
                data=raw,
            )
            for detail in item.get("port_details") or []:
                try:
                    port = int(detail.get("port") or 0)
                except (TypeError, ValueError):
                    continue
                if port <= 0:
                    continue
                protocol = str(detail.get("protocol") or "tcp")
                service = str(detail.get("service") or "") or service_for_port(port)
                product = str(detail.get("product") or "")
                version = str(detail.get("version") or "")
                extrainfo = str(detail.get("extrainfo") or "")
                full_version = " ".join(
                    x for x in (product, version, extrainfo) if x
                ).strip()
                tls_meta = detail.get("tls") if isinstance(detail.get("tls"), dict) else {}
                tls_subject = str(
                    detail.get("tls_subject") or detail.get("subject")
                    or tls_meta.get("subject") or ""
                )
                tls_issuer = str(
                    detail.get("tls_issuer") or detail.get("issuer")
                    or tls_meta.get("issuer") or ""
                )
                tls_enabled = bool(
                    detail.get("tls_enabled") or detail.get("tls")
                    or detail.get("sans") or detail.get("tls_versions")
                    or tls_subject or tls_issuer
                    or service.lower() in (
                        "https", "https-alt", "ssl", "tls", "smtps", "imaps",
                        "pop3s", "ldaps",
                    )
                )
                try:
                    self._db.record_port_scan(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        state="open",
                        service=service,
                        version=full_version,
                        tls_enabled=tls_enabled,
                    )
                except Exception as exc:
                    logger.debug("%s record_port_scan failed: %s", self.key, exc)
                try:
                    self._db.record_port_observation(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        service=service,
                        banner=full_version,
                        version=full_version,
                        tls_enabled=tls_enabled,
                        tls_subject=tls_subject,
                        tls_issuer=tls_issuer,
                        source=self.key,
                        raw_data=detail,
                    )
                except Exception as exc:
                    logger.debug(
                        "%s record_port_observation failed: %s", self.key, exc
                    )
                try:
                    self._db.record_network_service(
                        program_id=program_id,
                        asset_value=name,
                        ip=ip,
                        port=port,
                        protocol=protocol,
                        service=service,
                        version=full_version,
                        category=self._classify_service(service, port),
                        risk_level="informational",
                        confidence=int(confidence * 100),
                        source=self.key,
                    )
                except Exception as exc:
                    logger.debug(
                        "%s record_network_service failed: %s", self.key, exc
                    )
                try:
                    self._db.record_service_fingerprint(
                        program_id=program_id,
                        asset_value=name,
                        port=port,
                        protocol=protocol,
                        service=service,
                        version=full_version,
                        fingerprint=full_version or service,
                        source=self.key,
                        confidence=int(confidence * 100),
                    )
                except Exception as exc:
                    logger.debug(
                        "%s record_service_fingerprint failed: %s", self.key, exc
                    )
                if full_version:
                    try:
                        self._db.record_banner_evidence(
                            program_id=program_id,
                            asset_value=name,
                            ip=ip,
                            port=port,
                            protocol=protocol,
                            raw=full_version,
                            digest=hashlib.sha256(
                                full_version.encode("utf-8")
                            ).hexdigest()[:32],
                            source=self.key,
                        )
                    except Exception as exc:
                        logger.debug(
                            "%s record_banner_evidence failed: %s", self.key, exc
                        )
                port_count += 1
            if ip:
                try:
                    self._db.record_ip_asset(
                        program_id,
                        ip,
                        "",
                        "",
                        ports,
                        services,
                        self.key,
                    )
                except Exception as exc:
                    logger.debug("%s record_ip_asset failed: %s", self.key, exc)
            count += 1
        self._db.finish_recon_source(
            source_id=source_id, status="completed", result_count=count
        )
        self._audit().write(
            discovery_method,
            kind=self.key,
            query=query,
            found=count,
            ports=port_count,
            confidence=confidence,
        )
        return {
            "source_id": source_id,
            "recorded": count,
            "ports": port_count,
        }

    @staticmethod
    def _is_ip(value: str) -> bool:
        import ipaddress

        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    @staticmethod
    def _classify_service(service: str, port: int = 0) -> str:
        name = (service or "").lower()
        if "http" in name or port in (80, 443, 8000, 8080, 8443, 8888):
            return "web"
        if name in ("ssh", "telnet", "rdp", "ms-wbt-server", "vnc", "ftp"):
            return "remote_access"
        if name in (
            "mysql", "postgres", "postgresql", "ms-sql-s", "mssql", "redis",
            "mongodb", "elasticsearch", "oracle",
        ):
            return "database"
        if name in ("smtp", "imap", "pop3", "smtps", "imaps", "pop3s", "dns"):
            return "mail"
        if name in ("ldap", "ldaps", "domain", "microsoft-ds", "netbios-ssn",
                    "netbios-ns", "kerberos"):
            return "directory"
        return "other"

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
        if not self._resolve_binary():
            return None
        try:
            _rc, out, err = await self._run_command(
                [self._resolve_binary(), *self.version_args], timeout=30.0
            )
            text = (out or err or "").strip()
            return text or None
        except Exception:
            return None
