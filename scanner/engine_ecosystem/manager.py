"""Engine Manager — registration, discovery, health, lifecycle.

The EngineManager is the central authority for all security detection
engines. It owns engine registration, discovery, health checking, lifecycle
(start/stop/shutdown), configuration, execution monitoring, and failure
handling.

Core Enumerator logic never imports concrete engine classes directly — it
interacts only through this manager and the Engine contract. This keeps the
platform agnostic to which specialized engines are integrated.
"""

from __future__ import annotations

import asyncio
import time
import contextlib
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .discovery import EngineDiscoveryService
from .contracts import (
    Engine,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineRegistration,
    EngineStatus,
    EngineType,
)

logger = logging.getLogger("enumerator.engine_ecosystem.manager")


_BINARY_CACHE_TTL_SECONDS = 5.0
_BINARY_CACHE: dict[str, tuple[float, str | None]] = {}


def invalidate_binary_cache(engine_id: str | None = None) -> None:
    """Clear cached binary paths, optionally for one engine."""
    if engine_id is None:
        _BINARY_CACHE.clear()
    else:
        _BINARY_CACHE.pop(engine_id, None)


@dataclass
class EngineManagerConfig:
    """Configuration for the EngineManager itself."""

    health_check_interval_seconds: float = 30.0
    execution_timeout_seconds: int = 600
    max_concurrent_executions: int = 10
    auto_start_enabled: bool = False
    failed_engine_retention_seconds: int = 86400


@dataclass
class ExecutionRecord:
    """A tracked engine execution."""

    execution_id: str
    engine_id: str
    context: EngineExecutionContext
    status: str = "queued"  # queued | running | completed | failed | cancelled
    started_at: datetime | None = None
    completed_at: datetime | None = None
    result: EngineExecutionResult | None = None
    error: str | None = None


class EngineManager:
    """Manage the lifecycle and execution of detection engines.

    Responsibilities:
      - register engines
      - discover available engines
      - check engine health
      - manage lifecycle (start/stop/shutdown)
      - manage configuration
      - execute tasks
      - monitor failures
      - collect results

    Engines are added via :meth:`register_engine`. The manager does not
    instantiate engines itself — callers pass constructed engine instances.
    """

    def __init__(self, config: EngineManagerConfig | None = None):
        self.config = config or EngineManagerConfig()
        self._engines: dict[str, EngineRegistration] = {}
        self._executions: dict[str, ExecutionRecord] = {}
        self._execution_lock = asyncio.Lock()
        self._discovery: EngineDiscoveryService | None = None
        self._health_task: asyncio.Task[None] | None = None
        self._running = False

    # -- Registration & discovery --------------------------------------
    def register_engine(
        self,
        engine: Engine,
        *,
        config: EngineConfig | None = None,
        enabled: bool = True,
        auto_start: bool = False,
        tags: set[str] | None = None,
        priority: int = 0,
    ) -> EngineRegistration:
        """Register an engine instance with the manager.

        Returns the EngineRegistration. Raises ValueError if an engine with
        the same engine_id is already registered.
        """
        if engine.engine_id in self._engines:
            raise ValueError(
                f"engine '{engine.engine_id}' is already registered"
            )
        reg_config = config or EngineConfig(engine_id=engine.engine_id)
        registration = EngineRegistration(
            engine=engine,
            descriptor=engine.descriptor,
            config=reg_config,
            enabled=enabled,
            auto_start=auto_start,
            tags=set(tags or set()),
            priority=priority,
        )
        self._engines[engine.engine_id] = registration
        logger.info(
            "registered engine %s (%s v%s) type=%s enabled=%s",
            engine.engine_id, engine.name, engine.version,
            engine.engine_type.value, enabled,
        )
        return registration

    def get_engine(self, engine_id: str) -> Engine | None:
        reg = self._engines.get(engine_id)
        return reg.engine if reg else None

    @property
    def discovery(self) -> EngineDiscoveryService:
        if self._discovery is None:
            self._discovery = EngineDiscoveryService()
        return self._discovery

    def get_binary(self, engine_id: str) -> str | None:
        """Return the resolved executable path for an engine by name.

        Results are cached briefly to avoid repeating discovery during
        adapter resolution.
        """
        now = time.monotonic()
        cached = _BINARY_CACHE.get(engine_id)
        if cached is not None and (now - cached[0]) < _BINARY_CACHE_TTL_SECONDS:
            return cached[1]
        value = self.discovery.get_binary(engine_id)
        _BINARY_CACHE[engine_id] = (now, value)
        return value

    def invalidate_binary_cache(self, engine_id: str | None = None) -> None:
        invalidate_binary_cache(engine_id)

    def discover_engines(self) -> dict[str, dict]:
        """Scan the system for all catalogued engines."""
        return self.discovery.discover()

    def get_registration(self, engine_id: str) -> EngineRegistration | None:
        return self._engines.get(engine_id)

    def list_engines(self, *, enabled_only: bool = False,
                     engine_type: EngineType | None = None,
                     tag: str | None = None) -> list[EngineRegistration]:
        """List registered engines, optionally filtered."""
        result = []
        for reg in self._engines.values():
            if enabled_only and not reg.enabled:
                continue
            if engine_type is not None and reg.descriptor.engine_type != engine_type:
                continue
            if tag is not None and tag not in reg.tags:
                continue
            result.append(reg)
        result.sort(key=lambda r: (-r.priority, r.descriptor.name))
        return result

    def list_engine_descriptors(self) -> list[EngineDescriptor]:
        """Return static descriptors for all registered engines."""
        return [reg.descriptor for reg in self._engines.values()]

    def unregister_engine(self, engine_id: str, *, stop: bool = True) -> bool:
        """Unregister an engine. Optionally stop it first."""
        reg = self._engines.get(engine_id)
        if reg is None:
            return False
        if stop:
            with contextlib.suppress(Exception):
                asyncio.get_event_loop().run_until_complete(reg.engine.stop())
        del self._engines[engine_id]
        logger.info("unregistered engine %s", engine_id)
        return True

    def enable_engine(self, engine_id: str) -> bool:
        reg = self._engines.get(engine_id)
        if reg is None:
            return False
        reg.enabled = True
        return True

    def disable_engine(self, engine_id: str) -> bool:
        reg = self._engines.get(engine_id)
        if reg is None:
            return False
        reg.enabled = False
        return True

    # -- Configuration --------------------------------------------------
    def get_config(self, engine_id: str) -> EngineConfig | None:
        reg = self._engines.get(engine_id)
        return reg.config if reg else None

    def update_config(self, engine_id: str,
                      values: dict[str, Any]) -> EngineConfig | None:
        """Merge new values into an engine's config and re-validate."""
        reg = self._engines.get(engine_id)
        if reg is None:
            return None
        merged = {**reg.config.values, **values}
        reg.config.values = merged
        reg.config.source = "merged"
        reg.config.validated = False
        reg.config.validation_errors = []
        reg.config.updated_at = datetime.now(UTC)
        # Validation happens asynchronously via configure()
        return reg.config

    # -- Lifecycle ------------------------------------------------------
    async def start(self) -> None:
        """Start the manager's background health-monitoring loop."""
        if self._running:
            return
        self._running = True
        self._health_task = asyncio.create_task(self._health_loop())
        # Auto-start engines configured for it
        for reg in self._engines.values():
            if reg.auto_start and reg.enabled:
                with contextlib.suppress(Exception):
                    await self.start_engine(reg.engine.engine_id)
        logger.info("EngineManager started with %d engines", len(self._engines))

    async def stop(self) -> None:
        """Stop all engines and the health-monitoring loop."""
        self._running = False
        if self._health_task is not None:
            self._health_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._health_task
            self._health_task = None
        for reg in list(self._engines.values()):
            with contextlib.suppress(Exception):
                await reg.engine.stop()
        logger.info("EngineManager stopped")

    async def start_engine(self, engine_id: str) -> bool:
        """Start a single registered engine."""
        reg = self._engines.get(engine_id)
        if reg is None:
            logger.warning("start_engine: unknown engine %s", engine_id)
            return False
        if not reg.enabled:
            logger.warning("start_engine: engine %s is disabled", engine_id)
            return False
        engine = reg.engine
        if engine.status in (EngineStatus.STARTED, EngineStatus.HEALTHY,
                             EngineStatus.DEGRADED):
            return True
        try:
            reg.engine._health.status = EngineStatus.STARTING
            await engine.install_check()
            await engine.configure(reg.config)
            await engine.start()
            health = await engine.health_check()
            reg.engine._health = health
            reg.engine._started_at = datetime.now(UTC)
            logger.info("started engine %s status=%s", engine_id, health.status.value)
            return health.status in (EngineStatus.HEALTHY, EngineStatus.DEGRADED,
                                     EngineStatus.STARTED)
        except Exception as exc:
            logger.exception("failed to start engine %s: %s", engine_id, exc)
            reg.engine._health.status = EngineStatus.FAILED
            reg.engine._health.mark_unhealthy(str(exc), errors=[str(exc)])
            return False

    async def stop_engine(self, engine_id: str,
                          timeout_seconds: int = 30) -> bool:
        """Stop a single engine gracefully."""
        reg = self._engines.get(engine_id)
        if reg is None:
            return False
        try:
            await reg.engine.stop(timeout_seconds=timeout_seconds)
            reg.engine._started_at = None
            logger.info("stopped engine %s", engine_id)
            return True
        except Exception as exc:
            logger.exception("failed to stop engine %s: %s", engine_id, exc)
            return False

    async def shutdown_engine(self, engine_id: str) -> bool:
        """Shut down (release resources for) a single engine."""
        reg = self._engines.get(engine_id)
        if reg is None:
            return False
        try:
            await reg.engine.shutdown()
            reg.engine._health.status = EngineStatus.SHUTDOWN
            logger.info("shut down engine %s", engine_id)
            return True
        except Exception as exc:
            logger.exception("failed to shut down engine %s: %s", engine_id, exc)
            return False

    # -- Health ---------------------------------------------------------
    async def health_check_engine(self, engine_id: str) -> EngineHealth:
        """Run a health check on a single engine."""
        reg = self._engines.get(engine_id)
        if reg is None:
            return EngineHealth(
                status=EngineStatus.UNHEALTHY, message="unknown engine"
            )
        engine = reg.engine
        try:
            health = await engine.health_check()
            reg.engine._health = health
            return health
        except Exception as exc:
            reg.engine._health.mark_unhealthy(str(exc), errors=[str(exc)])
            return reg.engine._health

    async def health_check_all(self) -> dict[str, EngineHealth]:
        """Health check every registered engine."""
        results: dict[str, EngineHealth] = {}
        for engine_id in self._engines:
            results[engine_id] = await self.health_check_engine(engine_id)
        return results

    async def _health_loop(self) -> None:
        while self._running:
            try:
                await asyncio.sleep(self.config.health_check_interval_seconds)
                if not self._running:
                    break
                await self.health_check_all()
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("health loop error")

    # -- Execution ------------------------------------------------------
    async def execute_engine(self, engine_id: str,
                             context: EngineExecutionContext) -> EngineExecutionResult:
        """Execute a task on a single engine, tracking the execution."""
        reg = self._engines.get(engine_id)
        if reg is None:
            raise ValueError(f"unknown engine {engine_id}")
        if not reg.enabled:
            raise ValueError(f"engine {engine_id} is disabled")
        engine = reg.engine
        if engine.status not in (EngineStatus.READY, EngineStatus.STARTED,
                                 EngineStatus.HEALTHY, EngineStatus.DEGRADED):
            await self.start_engine(engine_id)

        record = ExecutionRecord(
            execution_id=context.execution_id,
            engine_id=engine_id,
            context=context,
            status="running",
            started_at=datetime.now(UTC),
        )
        async with self._execution_lock:
            self._executions[context.execution_id] = record

        try:
            engine._record_execution()
            result = await asyncio.wait_for(
                engine.execute(context),
                timeout=self.config.execution_timeout_seconds,
            )
            record.status = result.status
            record.completed_at = datetime.now(UTC)
            record.result = result
            logger.info(
                "engine %s execution %s completed status=%s targets=%d",
                engine_id, context.execution_id, result.status,
                result.targets_scanned,
            )
            return result
        except asyncio.CancelledError:
            record.status = "cancelled"
            record.completed_at = datetime.now(UTC)
            raise
        except TimeoutError:
            record.status = "failed"
            record.completed_at = datetime.now(UTC)
            record.error = "execution timeout"
            logger.error("engine %s execution %s timed out", engine_id,
                         context.execution_id)
            raise
        except Exception as exc:
            record.status = "failed"
            record.completed_at = datetime.now(UTC)
            record.error = str(exc)
            logger.exception("engine %s execution %s failed: %s", engine_id,
                             context.execution_id, exc)
            raise

    def get_execution(self, execution_id: str) -> ExecutionRecord | None:
        return self._executions.get(execution_id)

    def list_executions(self, *, engine_id: str | None = None,
                        status: str | None = None,
                        limit: int = 100) -> list[ExecutionRecord]:
        result = list(self._executions.values())
        if engine_id is not None:
            result = [r for r in result if r.engine_id == engine_id]
        if status is not None:
            result = [r for r in result if r.status == status]
        result.sort(key=lambda r: (r.started_at or datetime.min.replace(tzinfo=UTC)),
                    reverse=True)
        return result[:limit]

    def summary(self) -> dict[str, Any]:
        """Return a summary of manager state for GUI/CLI display."""
        engines = []
        for reg in self._engines.values():
            engines.append({
                "engine_id": reg.engine.engine_id,
                "name": reg.engine.name,
                "version": reg.engine.version,
                "type": reg.descriptor.engine_type.value,
                "status": reg.engine.status.value,
                "enabled": reg.enabled,
                "auto_start": reg.auto_start,
                "priority": reg.priority,
                "tags": sorted(reg.tags),
                "execution_count": reg.engine.execution_count,
                "registered_at": reg.registered_at.isoformat(),
            })
        executions_by_status: dict[str, int] = {}
        for r in self._executions.values():
            executions_by_status[r.status] = executions_by_status.get(r.status, 0) + 1
        return {
            "running": self._running,
            "engine_count": len(self._engines),
            "engines": engines,
            "execution_count": len(self._executions),
            "executions_by_status": executions_by_status,
            "health_check_interval_seconds": self.config.health_check_interval_seconds,
        }
