"""OWASP ZAP engine — concrete Engine contract implementation.

OWASP ZAP performs the specialized security operations (spidering, AJAX
spidering, passive scanning, active scanning, plugin/rule execution,
reporting). Enumerator *orchestrates* ZAP — it starts it, feeds it targets,
collects alerts and evidence, then hands results to the intelligence,
findings, and reporting layers.

ZAP is never modified or replaced. All detection logic runs inside ZAP
itself. This module only:

  * detects a ZAP installation
  * starts/stops/restarts ZAP in headless (daemon) mode
  * speaks ZAP's local REST API
  * translates ZAP alerts into normalized finding dicts
  * records findings into the Enumerator database when a Database handle is
    provided

All external-process and network failures are contained so a ZAP problem
never crashes Enumerator.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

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

logger = logging.getLogger("enumerator.engine_ecosystem.engines.zap")

# ZAP local API endpoints.
_ZAP_VERSION = "/JSON/core/view/version/"
_ZAP_HOSTS = "/JSON/core/view/hosts/"
_ZAP_SHUTDOWN = "/JSON/core/action/shutdown/"
_ZAP_SPIDER_SCAN = "/JSON/spider/action/scan/"
_ZAP_SPIDER_STATUS = "/JSON/spider/view/status/"
_ZAP_AJAX_SCAN = "/JSON/ajaxSpider/action/scan/"
_ZAP_AJAX_STATUS = "/JSON/ajaxSpider/view/status/"
_ZAP_ACTIVE_SCAN = "/JSON/ascan/action/scan/"
_ZAP_ACTIVE_STATUS = "/JSON/ascan/view/status/"
_ZAP_ALERTS = "/JSON/alert/view/alerts/"
_ZAP_SCAN_POLICIES = "/JSON/ascan/view/scanPolicies/"
_ZAP_CONTEXT_NEW = "/JSON/context/action/newContext/"
_ZAP_CONTEXT_INCLUDE = "/JSON/context/action/includeInContext/"
_ZAP_CONTEXT_EXCLUDE = "/JSON/context/action/excludeFromContext/"
_ZAP_URL_ADD_TO_SCOPE = "/JSON/core/action/addToScope/"
_ZAP_URL_REMOVE_FROM_SCOPE = "/JSON/core/action/removeFromScope/"
_ZAP_MESSAGES = "/JSON/core/view/messages/"
_ZAP_SESSION_NEW = "/JSON/core/action/newSession/"
_ZAP_SESSION_LOAD = "/JSON/core/action/loadSession/"

# ZAP alert risk -> Enumerator severity mapping.
_ZAP_RISK_TO_SEVERITY = {
    "0": "info",
    "1": "low",
    "2": "medium",
    "3": "high",
    "4": "critical",
}

# Default ZAP daemon port (ZAP's own default is 8080).
_DEFAULT_ZAP_PORT = 8080
_DEFAULT_ZAP_HOST = "127.0.0.1"

# Common ZAP binary names / install locations.
_ZAP_BINARY_NAMES = ["zaproxy", "zaproxy.bat", "zap", "ZAP"]
_ZAP_COMMON_LOCATIONS = [
    "/usr/bin/zaproxy",
    "/usr/local/bin/zaproxy",
    "/opt/zaproxy/zaproxy.sh",
    "/opt/zaproxy/zaproxy.bat",
    "C:\\Program Files\\OWASP\\Zed Attack Proxy\\zaproxy.bat",
    "C:\\Program Files\\ZAP\\zaproxy.bat",
    "C:\\Program Files (x86)\\OWASP\\Zed Attack Proxy\\zaproxy.bat",
]


@dataclass
class ZapEngineConfig:
    """Configuration for the ZAP engine."""

    zap_binary: str | None = None
    zap_host: str = _DEFAULT_ZAP_HOST
    zap_port: int = _DEFAULT_ZAP_PORT
    zap_api_key: str | None = None
    zap_start_timeout_seconds: float = 180.0
    zap_scan_timeout_seconds: float = 600.0
    zap_http_timeout_seconds: float = 10.0
    enable_spider: bool = True
    enable_ajax_spider: bool = False
    enable_active_scan: bool = True
    scan_policy_name: str = "Default Policy"
    max_spider_children: int = 10
    context_name: str = ""
    record_to_db: bool = True
    add_targets_to_scope: bool = True

    @classmethod
    def from_engine_config(cls, config: EngineConfig) -> ZapEngineConfig:
        values = config.values or {}
        return cls(
            zap_binary=values.get("zap_binary"),
            zap_host=values.get("zap_host", _DEFAULT_ZAP_HOST),
            zap_port=int(values.get("zap_port", _DEFAULT_ZAP_PORT)),
            zap_api_key=values.get("zap_api_key"),
            zap_start_timeout_seconds=float(
                values.get("zap_start_timeout_seconds", 60.0)
            ),
            zap_scan_timeout_seconds=float(
                values.get("zap_scan_timeout_seconds", 600.0)
            ),
            zap_http_timeout_seconds=float(
                values.get("zap_http_timeout_seconds", 10.0)
            ),
            enable_spider=bool(values.get("enable_spider", True)),
            enable_ajax_spider=bool(values.get("enable_ajax_spider", False)),
            enable_active_scan=bool(values.get("enable_active_scan", True)),
            scan_policy_name=str(
                values.get("scan_policy_name", "Default Policy")
            ),
            max_spider_children=int(values.get("max_spider_children", 10)),
            context_name=str(values.get("context_name", "")),
            record_to_db=bool(values.get("record_to_db", True)),
            add_targets_to_scope=bool(
                values.get("add_targets_to_scope", True)
            ),
        )


@dataclass
class ZapScanProgress:
    """Progress snapshot during a ZAP scan."""

    target: str
    phase: str  # spider | ajax_spider | active_scan | collecting | done
    progress: float  # 0.0 - 100.0
    alerts_found: int = 0
    urls_crawled: int = 0
    message: str = ""


class ZapEngine(Engine):
    """OWASP ZAP integration.

    Lifecycle:
        install_check -> configure -> start -> health_check ->
        execute (spider -> active scan -> collect alerts) -> stop -> shutdown

    ``db`` and ``program_id`` are optional. When provided, ZAP alerts are
    persisted to the Enumerator database via ``Database.record_finding``.
    """

    def __init__(
        self,
        descriptor: EngineDescriptor,
        config: EngineConfig | None = None,
        *,
        db: Database | None = None,
        program_id: int | None = None,
    ):
        super().__init__(descriptor, config or EngineConfig(engine_id=descriptor.engine_id))
        self._zap_config = ZapEngineConfig.from_engine_config(self.config)
        self._db = db
        self._program_id = program_id
        self._zap_binary_path: str | None = None
        self._process: asyncio.subprocess.Process | None = None
        self._client: httpx.AsyncClient | None = None
        self._base_url: str | None = None
        self._context_name: str | None = None
        self._progress_callbacks: list[Any] = []
        self._scan_logs: list[str] = []
        self._background_tasks: set[asyncio.Task[None]] = set()

    # -- contract: identity (inherited from Engine via descriptor) ------

    # -- controller: lifecycle ------------------------------------------
    async def install_check(self) -> bool:
        """Return True if a ZAP binary is discoverable."""
        self._zap_binary_path = self._discover_zap_binary()
        if self._zap_binary_path is None:
            self._health.mark_unhealthy("ZAP binary not found")
            return False
        self._health.mark_healthy("ZAP binary found", binary=self._zap_binary_path)
        return True

    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration."""
        self.config = config
        self._zap_config = ZapEngineConfig.from_engine_config(config)
        if self._zap_config.zap_binary:
            self._zap_binary_path = self._zap_config.zap_binary
        elif not self._zap_binary_path:
            self._zap_binary_path = self._discover_zap_binary()
        self._health.mark_healthy("Configured")

    async def start(self) -> None:
        """Launch ZAP in headless daemon mode and wait for it to be ready."""
        if self._process is not None:
            return  # already running

        if not self._zap_binary_path:
            raise RuntimeError("ZAP binary not found; run install_check first")

        host = self._zap_config.zap_host
        port = self._zap_config.zap_port
        self._base_url = f"http://{host}:{port}"

        zap_dir = str(Path(self._zap_binary_path).parent)
        # Use a unique ZAP home directory per engine instance to avoid
        # "home directory already in use" conflicts between runs.
        zap_home = self._project_root() / "workspaces" / f"zap-home-{self.engine_id}"
        zap_home.mkdir(parents=True, exist_ok=True)

        cmd = [
            self._zap_binary_path,
            "-daemon",
            "-host",
            host,
            "-port",
            str(port),
            "-dir",
            str(zap_home),
            "-config",
            "api.key=disable",  # no API key by default; operator can set one
        ]
        if self._zap_config.zap_api_key:
            cmd[-1] = f"-config api.key={self._zap_config.zap_api_key}"

        logger.info("starting ZAP daemon from %s: %s", zap_dir, " ".join(cmd))
        try:
            self._process = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=zap_dir,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            await self._cleanup_failed_start()
            raise RuntimeError(f"ZAP binary not executable: {exc}") from exc
        except Exception as exc:
            await self._cleanup_failed_start()
            raise RuntimeError(f"failed to start ZAP process: {exc}") from exc

        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._zap_config.zap_http_timeout_seconds,
        )
        deadline = asyncio.get_event_loop().time() + self._zap_config.zap_start_timeout_seconds
        last_error: str | None = None
        try:
            while asyncio.get_event_loop().time() < deadline:
                if self._process is not None and self._process.returncode is not None:
                    stderr = ""
                    if self._process.stderr:
                        try:
                            stderr = (await self._process.stderr.read()).decode(
                                "utf-8", errors="replace"
                            )[:2000]
                        except Exception:
                            stderr = "<unreadable>"
                    raise RuntimeError(
                        f"ZAP process exited during startup (code "
                        f"{self._process.returncode}): {stderr}"
                    )
                try:
                    version = await self._get_json(_ZAP_VERSION)
                    if version:
                        logger.info(
                            "ZAP ready on %s (version=%s)", self._base_url, version
                        )
                        self._health.mark_healthy(
                            "ZAP daemon ready", zap_version=str(version)
                        )
                        return
                except Exception as exc:
                    last_error = str(exc)
                await asyncio.sleep(1.0)
        except Exception:
            await self._cleanup_failed_start()
            raise
        raise RuntimeError(
            f"ZAP did not become ready within "
            f"{self._zap_config.zap_start_timeout_seconds}s: {last_error}"
        )

    async def _cleanup_failed_start(self) -> None:
        """Kill a partially-started process and mark the engine unhealthy."""
        if self._process is not None:
            try:
                self._process.terminate()
                await asyncio.wait_for(self._process.wait(), timeout=5)
            except Exception:
                try:
                    self._process.kill()
                except Exception:
                    pass
            self._process = None
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None
        self._base_url = None
        self._health.mark_unhealthy("ZAP start failed")

    async def health_check(self) -> EngineHealth:
        """Probe ZAP via the version endpoint."""
        if self._client is None or self._base_url is None:
            self._health.mark_unhealthy("ZAP not started")
            return self._health
        try:
            version = await self._get_json(_ZAP_VERSION)
            if version:
                self._health.mark_healthy(
                    "ZAP reachable", zap_version=str(version)
                )
            else:
                self._health.mark_degraded("ZAP reachable but no version")
        except Exception as exc:
            self._health.mark_unhealthy(str(exc), errors=[str(exc)])
        return self._health

    async def restart(self, timeout_seconds: int = 60) -> None:
        """Stop and restart ZAP."""
        await self.stop(timeout_seconds=timeout_seconds)
        self._process = None
        self._client = None
        self._base_url = None
        self._context_name = None
        await self.start()

    async def execute(self, context: EngineExecutionContext) -> EngineExecutionResult:
        """Run a ZAP assessment against the context targets.

        Workflow: spider -> (optional ajax spider) -> active scan -> collect
        alerts. Each alert is recorded to the database (when configured) and
        normalized into a finding dict.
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

        if self._client is None or self._base_url is None:
            return EngineExecutionResult(
                execution_id=context.execution_id,
                engine_id=self.engine_id,
                status="failed",
                started_at=started_at,
                errors=["ZAP not started"],
            )

        program_id = context.program_id or self._program_id

        # Setup: create context and add targets to scope.
        context_name = self._zap_config.context_name or f"enumerator-{context.execution_id[:8]}"
        try:
            await self._ensure_context(context_name)
        except Exception as exc:
            logger.warning("failed to create ZAP context: %s", exc)

        if self._zap_config.add_targets_to_scope:
            for target in targets:
                try:
                    await self._add_to_scope(target)
                except Exception as exc:
                    logger.warning("failed to add %s to ZAP scope: %s", target, exc)

        alerts: list[dict[str, Any]] = []
        errors: list[str] = []
        targets_scanned = 0
        urls_crawled = 0

        for target in targets:
            try:
                targets_scanned += 1
                self._emit_progress(ZapScanProgress(
                    target=target,
                    phase="starting",
                    progress=0.0,
                    message=f"Starting ZAP assessment for {target}",
                ))
                target_alerts, crawled = await self._scan_target(target)
                alerts.extend(target_alerts)
                urls_crawled += crawled
                self._emit_progress(ZapScanProgress(
                    target=target,
                    phase="done",
                    progress=100.0,
                    alerts_found=len(target_alerts),
                    urls_crawled=crawled,
                    message=f"Completed {target}: {len(target_alerts)} alerts",
                ))
            except Exception as exc:
                logger.exception("ZAP scan failed for %s: %s", target, exc)
                errors.append(f"{target}: {exc}")

        # Record findings to the database.
        if self._db is not None and program_id is not None and alerts:
            await self._record_findings(alerts, program_id)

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
            raw_results=alerts,
            errors=errors,
            metrics={
                "urls_crawled": urls_crawled,
                "alerts_found": len(alerts),
            },
        )

    async def execute_stream(
        self, context: EngineExecutionContext
    ):
        """Async generator emitting StreamResult objects during execution.

        Emits progress updates as scans run so the GUI can display real-time
        ZAP progress.
        """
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
            for idx, err in enumerate(result.errors, start=len(result.raw_results or []) + 1):
                yield StreamResult(
                    execution_id=result.execution_id,
                    engine_id=self.engine_id,
                    sequence=idx,
                    kind="log",
                    data={"error": err},
                )

    async def stop(self, timeout_seconds: int = 30) -> None:
        """Gracefully stop ZAP via the shutdown API, then terminate the process."""
        if self._client is not None and self._base_url is not None:
            try:
                await self._client.get(_ZAP_SHUTDOWN, timeout=5.0)
            except Exception:
                pass  # best effort; process termination follows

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

        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            self._client = None
        self._base_url = None
        self._context_name = None
        for task in self._background_tasks:
            task.cancel()
        self._background_tasks.clear()
        self._health.mark_unhealthy("ZAP stopped")

    async def shutdown(self) -> None:
        """Release all resources. Not restartable."""
        await self.stop()
        self._health.mark_unhealthy("ZAP shut down", errors=[])

    # -- controller: logs ----------------------------------------------
    def get_logs(self) -> list[str]:
        """Return collected ZAP scan logs."""
        return list(self._scan_logs)

    def _log(self, message: str) -> None:
        """Append a log entry."""
        ts = datetime.now(UTC).isoformat()
        self._scan_logs.append(f"[{ts}] {message}")
        logger.info(message)

    # -- ZAP API helpers ---------------------------------------------
    async def _get_json(self, path: str, params: dict[str, Any] | None = None
                        ) -> Any:
        if self._client is None:
            raise RuntimeError("ZAP client not initialized")
        params = dict(params or {})
        if self._zap_config.zap_api_key:
            params["apikey"] = self._zap_config.zap_api_key
        resp = await self._client.get(path, params=params)
        resp.raise_for_status()
        return resp.json()

    async def _post_json(self, path: str, params: dict[str, Any] | None = None
                         ) -> Any:
        if self._client is None:
            raise RuntimeError("ZAP client not initialized")
        params = dict(params or {})
        if self._zap_config.zap_api_key:
            params["apikey"] = self._zap_config.zap_api_key
        resp = await self._client.post(path, params=params)
        resp.raise_for_status()
        return resp.json()

    async def _scan_target(self, target: str) -> tuple[list[dict[str, Any]], int]:
        """Run spider (+ajax) + active scan against one target.

        Returns (alerts, urls_crawled).
        """
        if not target.lower().startswith(("http://", "https://")):
            target = "http://" + target

        urls_crawled = 0

        # Spider.
        if self._zap_config.enable_spider:
            self._emit_progress(ZapScanProgress(
                target=target, phase="spider", progress=0.0,
                message="Running ZAP spider",
            ))
            await self._start_spider(target)
            urls_crawled = await self._wait_for_spider(target)
            self._emit_progress(ZapScanProgress(
                target=target, phase="spider", progress=100.0,
                urls_crawled=urls_crawled,
                message=f"Spider complete: {urls_crawled} URLs",
            ))

        # AJAX spider (optional).
        if self._zap_config.enable_ajax_spider:
            self._emit_progress(ZapScanProgress(
                target=target, phase="ajax_spider", progress=0.0,
                message="Running ZAP AJAX spider",
            ))
            await self._start_ajax_spider(target)
            await self._wait_for_ajax_spider()
            self._emit_progress(ZapScanProgress(
                target=target, phase="ajax_spider", progress=100.0,
                message="AJAX spider complete",
            ))

        # Active scan.
        if self._zap_config.enable_active_scan:
            self._emit_progress(ZapScanProgress(
                target=target, phase="active_scan", progress=0.0,
                message="Running ZAP active scan",
            ))
            await self._start_active_scan(target)
            await self._wait_for_active_scan(target)
            self._emit_progress(ZapScanProgress(
                target=target, phase="active_scan", progress=100.0,
                message="Active scan complete",
            ))

        # Collect alerts.
        self._emit_progress(ZapScanProgress(
            target=target, phase="collecting", progress=0.0,
            message="Collecting ZAP alerts",
        ))
        alerts = await self._get_alerts(target)
        self._emit_progress(ZapScanProgress(
            target=target, phase="collecting", progress=100.0,
            alerts_found=len(alerts),
            message=f"Collected {len(alerts)} alerts",
        ))

        return alerts, urls_crawled

    async def _start_spider(self, target: str) -> None:
        params: dict[str, Any] = {"url": target, "recurse": "true"}
        if self._zap_config.max_spider_children:
            params["maxChildren"] = str(self._zap_config.max_spider_children)
        if self._context_name:
            params["contextName"] = self._context_name
        await self._get_json(_ZAP_SPIDER_SCAN, params=params)

    async def _wait_for_spider(self, target: str) -> int:
        """Wait for spider to complete. Returns number of URLs crawled."""
        deadline = asyncio.get_event_loop().time() + self._zap_config.zap_scan_timeout_seconds
        last_status = "0"
        while asyncio.get_event_loop().time() < deadline:
            status = await self._get_json(_ZAP_SPIDER_STATUS)
            if isinstance(status, dict):
                last_status = str(status.get("status", "0"))
                if last_status == "100":
                    # Get number of URLs crawled.
                    try:
                        hosts = await self._get_json(_ZAP_HOSTS)
                        return len(hosts) if isinstance(hosts, list) else 0
                    except Exception:
                        return 0
            self._emit_progress(ZapScanProgress(
                target=target, phase="spider",
                progress=float(last_status) if last_status.isdigit() else 0.0,
                message=f"Spider progress: {last_status}%",
            ))
            await asyncio.sleep(2.0)
        raise TimeoutError("ZAP spider did not complete in time")

    async def _start_ajax_spider(self, target: str) -> None:
        params: dict[str, Any] = {"url": target}
        if self._context_name:
            params["contextName"] = self._context_name
        await self._get_json(_ZAP_AJAX_SCAN, params=params)

    async def _wait_for_ajax_spider(self) -> None:
        deadline = asyncio.get_event_loop().time() + self._zap_config.zap_scan_timeout_seconds
        while asyncio.get_event_loop().time() < deadline:
            status = await self._get_json(_ZAP_AJAX_STATUS)
            if isinstance(status, dict) and status.get("status") in ("stopped", "finished"):
                return
            await asyncio.sleep(2.0)
        raise TimeoutError("ZAP AJAX spider did not complete in time")

    async def _start_active_scan(self, target: str) -> None:
        params: dict[str, Any] = {
            "url": target,
            "recurse": "true",
            "inScopeOnly": "false",
            "scanPolicyName": self._zap_config.scan_policy_name,
        }
        if self._context_name:
            params["contextName"] = self._context_name
        await self._get_json(_ZAP_ACTIVE_SCAN, params=params)

    async def _wait_for_active_scan(self, target: str) -> None:
        deadline = asyncio.get_event_loop().time() + self._zap_config.zap_scan_timeout_seconds
        last_status = "0"
        while asyncio.get_event_loop().time() < deadline:
            status = await self._get_json(_ZAP_ACTIVE_STATUS)
            if isinstance(status, dict):
                last_status = str(status.get("status", "0"))
                if last_status == "100":
                    return
                self._emit_progress(ZapScanProgress(
                    target=target, phase="active_scan",
                    progress=float(last_status) if last_status.isdigit() else 0.0,
                    message=f"Active scan progress: {last_status}%",
                ))
            await asyncio.sleep(5.0)
        raise TimeoutError("ZAP active scan did not complete in time")

    async def _get_alerts(self, target: str) -> list[dict[str, Any]]:
        """Fetch ZAP alerts matching the target URL."""
        alerts: list[dict[str, Any]] = []
        try:
            data = await self._get_json(
                _ZAP_ALERTS, params={"baseurl": target, "start": "0", "count": "10000"}
            )
        except Exception as exc:
            logger.warning("failed to retrieve ZAP alerts for %s: %s", target, exc)
            return alerts

        if isinstance(data, dict):
            alerts = data.get("alerts", []) or []
        elif isinstance(data, list):
            alerts = data

        normalized: list[dict[str, Any]] = []
        for alert in alerts:
            normalized.append(self._normalize_alert(alert, target))
        return normalized

    def _normalize_alert(self, alert: dict[str, Any], target: str
                         ) -> dict[str, Any]:
        """Convert a raw ZAP alert dict into a normalized finding dict."""
        risk = str(alert.get("risk", "0"))
        confidence = str(alert.get("confidence", "0"))
        return {
            "result_id": alert.get("id", ""),
            "title": alert.get("alert", ""),
            "description": alert.get("description", ""),
            "target": alert.get("url", target),
            "endpoint": alert.get("url", target),
            "severity": _ZAP_RISK_TO_SEVERITY.get(risk, "informational"),
            "confidence": self._zap_confidence_to_level(confidence),
            "confidence_score": self._zap_confidence_score(confidence),
            "vuln_class": alert.get("cweid", ""),
            "cwe": alert.get("cweid", ""),
            "evidence": alert.get("evidence", ""),
            "source_engine": "zap",
            "raw_zap_alert": alert,
        }

    @staticmethod
    def _zap_confidence_to_level(confidence: str) -> str:
        mapping = {"0": "low", "1": "medium", "2": "high", "3": "confirmed"}
        return mapping.get(confidence, "low")

    @staticmethod
    def _zap_confidence_score(confidence: str) -> float:
        return {"0": 0.25, "1": 0.5, "2": 0.75, "3": 1.0}.get(confidence, 0.25)

    # -- ZAP context & scope management ----------------------------------
    async def _ensure_context(self, context_name: str) -> None:
        """Create a ZAP context if it doesn't already exist."""
        self._context_name = context_name
        try:
            await self._post_json(_ZAP_CONTEXT_NEW, params={"contextName": context_name})
            self._log(f"Created ZAP context: {context_name}")
        except Exception as exc:
            # Context may already exist; check if it's accessible.
            self._log(f"Context creation note: {exc}")

    async def _add_to_scope(self, target: str) -> None:
        """Add a target URL to ZAP scope."""
        if not target.lower().startswith(("http://", "https://")):
            target = "http://" + target
        try:
            await self._post_json(_ZAP_URL_ADD_TO_SCOPE, params={"url": target})
            self._log(f"Added to ZAP scope: {target}")
        except Exception as exc:
            self._log(f"Failed to add {target} to scope: {exc}")

    # -- persistence --------------------------------------------------
    async def _record_findings(self, alerts: list[dict[str, Any]],
                                program_id: int) -> None:
        """Persist ZAP alerts to the Enumerator database."""
        if self._db is None:
            return
        started = datetime.now(UTC).isoformat()
        try:
            scan_id = self._db.record_scan(
                domain_id=0,
                summary={"total": len(alerts), "confirmed": 0, "manual": 0,
                         "elapsed": 0},
                started_at=started,
                program_id=program_id,
            )
        except Exception as exc:
            logger.warning("failed to create ZAP scan record: %s", exc)
            return

        for alert in alerts:
            try:
                f = {
                    "title": alert.get("title", "ZAP alert"),
                    "class": alert.get("vuln_class", ""),
                    "vuln_class": alert.get("vuln_class", ""),
                    "cwe": alert.get("cwe", ""),
                    "severity": alert.get("severity", "informational"),
                    "confidence": alert.get("confidence_score", 0.0),
                    "target": alert.get("target", ""),
                    "endpoint": alert.get("endpoint", ""),
                    "subdomain": alert.get("target", ""),
                    "service": "zap",
                    "status": "new",
                    "evidence": alert.get("evidence", ""),
                    "cvss": {},
                    "duplicate_of": None,
                    "asset_id": None,
                    "http_status": None,
                }
                self._db.record_finding(scan_id, f, program_id=program_id)
            except Exception as exc:
                logger.warning("failed to record ZAP finding: %s", exc)

    # -- progress callbacks --------------------------------------------
    def add_progress_callback(self, callback: Any) -> None:
        """Register a callback for scan progress updates."""
        self._progress_callbacks.append(callback)

    def _emit_progress(self, progress: ZapScanProgress) -> None:
        """Emit progress to all registered callbacks."""
        self._log(f"[{progress.phase}] {progress.message}")
        for cb in self._progress_callbacks:
            try:
                if asyncio.iscoroutinefunction(cb):
                    task = asyncio.create_task(cb(progress))
                    self._background_tasks.add(task)
                    task.add_done_callback(self._background_tasks.discard)
                else:
                    cb(progress)
            except Exception:
                pass  # never let a callback crash the engine

    # -- discovery helpers --------------------------------------------
    def _discover_zap_binary(self) -> str | None:
        """Locate the ZAP binary.

        Priority order:
          1. Bundled ZAP inside Enumerator (engines/zap/ZAP_2.17.1/zap.bat)
          2. ZAP on PATH (zaproxy, zap, etc.)
          3. Common install locations
        """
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
        bundled = self._bundled_zap_binary()
        if bundled is not None:
            return bundled

        for name in _ZAP_BINARY_NAMES:
            found = shutil.which(name)
            if found:
                return found

        for location in _ZAP_COMMON_LOCATIONS:
            if Path(location).exists():
                return location
        return None

    @staticmethod
    def _project_root() -> Path:
        """Return the Enumerator project root directory."""
        return Path(__file__).resolve().parent.parent.parent.parent

    @staticmethod
    def _bundled_zap_binary() -> str | None:
        """Return the bundled ZAP binary path if it exists, else None."""
        root = ZapEngine._project_root()
        candidates = [
            root / "engines" / "zap" / "ZAP_2.17.1" / "zap.bat",
            root / "engines" / "zap" / "zap.bat",
            root / "engines" / "zap" / "ZAP_2.17.1" / "zap.sh",
            root / "engines" / "zap" / "zap.sh",
        ]
        for cand in candidates:
            if cand.exists():
                return str(cand)
        return None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return (f"<ZapEngine {self.engine_id} binary={self._zap_binary_path} "
                f"status={self.status.value}>")
