"""Engine Ecosystem — Pluggable security detection engine contracts.

This module defines the abstract interface contract that every security
detection engine must implement to integrate with Enumerator. Engines are
*not* vulnerability scanners themselves — they are specialized detection
capabilities that feed into Enumerator's intelligence, orchestration,
validation, and reporting layers.

Engines follow a consistent lifecycle contract:
    register -> discover -> configure -> health_check -> start ->
    execute -> collect results -> health_monitor -> stop -> shutdown

No concrete engine integrations (ZAP, Nuclei, etc.) live here. This is a
pure contract layer so future engines can be added without touching core
Enumerator logic.
"""

from __future__ import annotations

import logging
from pathlib import Path
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any


logger = logging.getLogger("enumerator.engine_ecosystem.contracts")


class EngineType(str, Enum):
    """High-level category of a detection engine."""

    DAST = "dast"
    SAST = "sast"
    RECON = "recon"
    CRAWL = "crawl"
    VULN_TEMPLATE = "vuln_template"
    VALIDATION = "validation"
    SPECIALIZED_ANALYSIS = "specialized_analysis"
    INTELLIGENCE = "intelligence"


class EngineStatus(str, Enum):
    """Lifecycle status of an engine instance."""

    UNREGISTERED = "unregistered"
    REGISTERED = "registered"
    CONFIGURING = "configuring"
    READY = "ready"
    STARTING = "starting"
    STARTED = "started"
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    STOPPING = "stopping"
    STOPPED = "stopped"
    FAILED = "failed"
    SHUTDOWN = "shutdown"


class EngineCapability(str, Enum):
    """Capability flags describing what an engine can do."""

    TARGET_SCOPING = "target_scoping"
    AUTHENTICATION = "authentication"
    ACTIVE_SCAN = "active_scan"
    PASSIVE_SCAN = "passive_scan"
    AUTHORIZED_ONLY = "authorized_only"
    STREAMING_RESULTS = "streaming_results"
    BATCH_RESULTS = "batch_results"
    ASYNC_EXECUTION = "async_execution"
    RESULT_NORMALIZATION = "result_normalization"


@dataclass(frozen=True)
class EngineDescriptor:
    """Static descriptor describing an engine's identity and capabilities.

    This is the metadata returned during discovery and registration. It is
    intentionally immutable so engine identity cannot be altered at runtime.
    """

    engine_id: str
    name: str
    version: str
    engine_type: EngineType
    description: str = ""
    capabilities: frozenset[EngineCapability] = frozenset()
    required_config_keys: frozenset[str] = frozenset()
    optional_config_keys: frozenset[str] = frozenset()
    default_config: dict[str, Any] = field(default_factory=dict)
    min_python_version: str | None = None
    external_dependencies: list[str] = field(default_factory=list)


@dataclass
class EngineHealth:
    """Health report for an engine instance."""

    status: EngineStatus
    message: str = ""
    last_check: datetime | None = None
    check_duration_ms: float | None = None
    metrics: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def mark_healthy(self, message: str = "", **metrics: Any) -> None:
        self.status = EngineStatus.HEALTHY
        self.message = message
        self.last_check = datetime.now(UTC)
        self.metrics.update(metrics)
        self.errors.clear()

    def mark_degraded(self, message: str = "", **metrics: Any) -> None:
        self.status = EngineStatus.DEGRADED
        self.message = message
        self.last_check = datetime.now(UTC)
        self.metrics.update(metrics)

    def mark_unhealthy(self, message: str = "", errors: list[str] | None = None,
                       **metrics: Any) -> None:
        self.status = EngineStatus.UNHEALTHY
        self.message = message
        self.last_check = datetime.now(UTC)
        self.metrics.update(metrics)
        if errors:
            self.errors = list(errors)


@dataclass
class EngineConfig:
    """Runtime configuration for an engine instance.

    Holds the merged configuration (defaults + operator overrides) plus
    validation state. Configuration changes do not take effect until the
    engine is restarted via :meth:`Engine.start`.
    """

    engine_id: str
    values: dict[str, Any] = field(default_factory=dict)
    source: str = "defaults"  # "defaults" | "operator" | "merged"
    validated: bool = False
    validation_errors: list[str] = field(default_factory=list)
    updated_at: datetime | None = None

    def is_valid(self) -> bool:
        return self.validated and not self.validation_errors


@dataclass
class EngineExecutionContext:
    """Context passed to an engine at execution time.

    Provides the target, scope, intelligence context, authorization, and
    assessment objectives so the engine can make informed decisions about
    what to scan and how.
    """

    execution_id: str
    program_id: int | None = None
    root: str | None = None
    targets: list[str] | None = None
    scope: dict[str, Any] | None = None
    technologies: list[str] | None = None
    endpoints: list[str] | None = None
    parameters: list[str] | None = None
    auth_profile: dict[str, Any] | None = None
    authorized: bool = False
    authorization: dict[str, Any] | None = None
    objectives: list[str] | None = None
    mode: str = "passive"  # passive | active | full
    max_runtime_seconds: int | None = None
    concurrency: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class EngineExecutionResult:
    """Result returned by an engine execution.

    Raw engine output before normalization into the unified security result
    model. Engines return their native format here; the normalizer converts
    to the unified model.
    """

    execution_id: str
    engine_id: str
    status: str = "completed"  # completed | partial | failed | cancelled
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: float | None = None
    targets_scanned: int = 0
    raw_results: list[dict[str, Any]] | None = None
    errors: list[str] | None = None
    warnings: list[str] | None = None
    metrics: dict[str, Any] | None = None
    artifacts: dict[str, Any] | None = None  # file paths, screenshots, etc.
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class StreamResult:
    """A single streaming result emitted by an engine during execution."""

    execution_id: str
    engine_id: str
    sequence: int
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    kind: str = "finding"  # finding | metric | log | artifact | status
    data: dict[str, Any] | None = None


class Engine(ABC):
    """Abstract base class for all Enumerator detection engines.

    Every engine integration must subclass this and implement the abstract
    methods. Engines are discovered, registered, and managed by the
    :class:`EngineManager` without the core platform knowing their concrete
    implementation.
    """

    def __init__(self, descriptor: EngineDescriptor, config: EngineConfig | None = None):
        self.descriptor = descriptor
        self.config = config or EngineConfig(engine_id=descriptor.engine_id)
        self._health = EngineHealth(status=EngineStatus.UNREGISTERED)
        self._started_at: datetime | None = None
        self._execution_count = 0

    # -- Identity -------------------------------------------------------
    @property
    def engine_id(self) -> str:
        return self.descriptor.engine_id

    @property
    def name(self) -> str:
        return self.descriptor.name

    @property
    def version(self) -> str:
        return self.descriptor.version

    @property
    def engine_type(self) -> EngineType:
        return self.descriptor.engine_type

    @property
    def status(self) -> EngineStatus:
        return self._health.status

    @property
    def health(self) -> EngineHealth:
        return self._health

    @property
    def started_at(self) -> datetime | None:
        return self._started_at

    @property
    def execution_count(self) -> int:
        return self._execution_count

    # -- Lifecycle ------------------------------------------------------
    @abstractmethod
    async def install_check(self) -> bool:
        """Verify external dependencies/binaries are available.

        Returns True if the engine can run, False otherwise. Does not
        install anything — purely a preflight check.
        """

    @abstractmethod
    async def configure(self, config: EngineConfig) -> None:
        """Validate and apply configuration. May raise ValueError on
        invalid config. Does not start the engine."""

    @abstractmethod
    async def start(self) -> None:
        """Initialize runtime resources (connections, processes, temp dirs).
        Must transition status to STARTED/READY or FAILED."""

    @abstractmethod
    async def health_check(self) -> EngineHealth:
        """Probe engine health and return an EngineHealth report. Must not
        block for more than a few seconds."""

    @abstractmethod
    async def execute(self, context: EngineExecutionContext) -> EngineExecutionResult:
        """Run a detection task against the provided target/context.

        Returns a result envelope. For long-running scans, prefer emitting
        StreamResult objects via an async generator subclass instead.
        """

    @abstractmethod
    async def stop(self, timeout_seconds: int = 30) -> None:
        """Gracefully stop the engine. Wait up to timeout_seconds for
        in-flight executions to complete."""

    async def restart(self, timeout_seconds: int = 60) -> None:
        """Stop and restart the engine.

        Default implementation calls :meth:`stop` then :meth:`start`.
        Subclasses may override for engine-specific restart logic.
        """
        await self.stop(timeout_seconds=timeout_seconds)
        await self.start()

    @abstractmethod
    async def shutdown(self) -> None:
        """Release all resources. Transition to SHUTDOWN. Not restartable."""

    # -- Optional streaming ---------------------------------------------
    async def execute_stream(self, context: EngineExecutionContext):
        """Async generator emitting StreamResult objects during execution.

        Default implementation wraps :meth:`execute` into a single stream
        result. Override for engines that produce incremental results.
        """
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

    # -- Helpers --------------------------------------------------------
    def __getattribute__(self, name):
        if (
            isinstance(name, str)
            and name.endswith("_binary_path")
            and not name.startswith("__")
        ):
            # Config overrides take priority.
            override = None
            try:
                values = super().__getattribute__("_values")
            except AttributeError:
                values = None
            if isinstance(values, dict):
                key = None
                try:
                    key = super().__getattribute__("key")
                except AttributeError:
                    key = None
                if key:
                    override = values.get(f"{key}_binary")
                if override is None:
                    prefix = name[:-len("_binary_path")].lstrip("_")
                    if prefix:
                        override = values.get(f"{prefix}_binary")
            try:
                config = super().__getattribute__("_config")
            except AttributeError:
                config = None
            if override is None and config is not None:
                prefixes = [name[:-len("_binary_path")].lstrip("_")]
                try:
                    key = super().__getattribute__("key")
                except AttributeError:
                    key = None
                if key and "" in prefixes:
                    pass
                if key:
                    prefixes.append(key)
                for prefix in prefixes:
                    if not prefix:
                        continue
                    candidate = getattr(config, f"{prefix}_binary", None)
                    if candidate:
                        override = candidate
                        break
            if override is not None:
                try:
                    if Path(str(override)).exists():
                        return str(override)
                except Exception:
                    pass
            # Resolve through EngineManager instead of cached fields.
            try:
                engine_id = super().__getattribute__("engine_id")
            except Exception:
                engine_id = None
            manager = None
            for attr in ("_manager", "engine_manager", "manager"):
                try:
                    manager = super().__getattribute__(attr)
                except AttributeError:
                    manager = None
                if manager is not None:
                    break
            if manager is None:
                try:
                    from . import manager as _manager_mod

                    manager = _manager_mod.EngineManager()
                except Exception:
                    manager = None
            if manager is not None and engine_id is not None:
                try:
                    resolved = manager.get_binary(engine_id)
                except Exception:
                    resolved = None
                if resolved:
                    return resolved
            # Backward-compatible fallback for tests and cached values.
            try:
                return super().__getattribute__(name)
            except AttributeError:
                return None
        return super().__getattribute__(name)

    def _run_parser(
        self, raw: str, output_format: str | None = None, *,
        fallback: bool = True,
    ) -> list[dict[str, Any]]:
        """Parse raw engine output using the generic parser layer.

        Output format priority: JSONL > JSON > XML > TEXT. If
        ``output_format`` is given it overrides the engine's declared
        format. Malformed records are skipped; a single bad record never
        aborts the scan. When ``fallback`` is True (default) a parse
        failure falls back to the text parser.
        """
        fmt = output_format or getattr(self, "output_format", None)
        if not fmt:
            values = getattr(
                getattr(self, "config", None), "values", None
            ) or {}
            if isinstance(values, dict):
                fmt = values.get("output_format")
        if not fmt:
            fmt = "text"
        try:
            from .parsers import OutputFormat, parse_output

            parsed = parse_output(OutputFormat(fmt), raw)
            return parsed if parsed else []
        except Exception as exc:
            logger.debug(
                "%s: parsing failed: %s",
                getattr(self, "engine_id", "?"), exc,
            )
            if not fallback:
                return []
            try:
                from .parsers import OutputFormat, parse_output

                return parse_output(OutputFormat.TEXT, raw)
            except Exception:
                return []

    def _record_execution(self) -> None:
        self._execution_count += 1

    def __repr__(self) -> str:
        return f"<Engine {self.engine_id} ({self.name} v{self.version}) status={self.status.value}>"


@dataclass
class EngineRegistration:
    """Record of a registered engine in the EngineManager."""

    engine: Engine
    descriptor: EngineDescriptor
    config: EngineConfig
    registered_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    enabled: bool = True
    auto_start: bool = False
    tags: set[str] = field(default_factory=set)
    priority: int = 0  # higher priority = scheduled first
