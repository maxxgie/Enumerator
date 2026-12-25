"""Engine Adapter Framework — standardized interface for external/internal engines.

This module provides a common contract for all engines (binaries and internal
modules) to integrate with Enumerator's execution architecture. Every engine
executes through the same interface: adapter -> binary -> normalizer -> result.

The framework is engine-agnostic: it defines contracts, not engine logic.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import threading
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("enumerator.infra.engine_adapter")

# ---------------------------------------------------------------------------
# Engine capability / data types
# ---------------------------------------------------------------------------

class EngineCapability(str, Enum):
    SUBDOMAIN_DISCOVERY = "subdomain_discovery"
    DNS_RESOLUTION = "dns_resolution"
    HTTP_PROBING = "http_probing"
    CRAWLING = "crawling"
    PORT_SCANNING = "port_scanning"
    VULNERABILITY_DETECTION = "vulnerability_detection"
    TECHNOLOGY_DETECTION = "technology_detection"
    TLS_INTELLIGENCE = "tls_intelligence"
    SERVICE_DETECTION = "service_detection"
    CUSTOM = "custom"


class EngineType(str, Enum):
    BINARY = "binary"
    INTERNAL = "internal"
    API = "api"


class EngineStatus(str, Enum):
    UNKNOWN = "unknown"
    READY = "ready"
    NOT_INSTALLED = "not_installed"
    MISCONFIGURED = "misconfigured"
    ERROR = "error"


class ExecutionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Engine metadata
# ---------------------------------------------------------------------------

@dataclass
class EngineMetadata:
    """Descriptor for an engine."""

    engine_id: str = ""
    name: str = ""
    version: str = ""
    description: str = ""
    engine_type: EngineType = EngineType.BINARY
    capabilities: List[str] = field(default_factory=list)
    inputs: List[str] = field(default_factory=list)   # data types consumed
    outputs: List[str] = field(default_factory=list)  # data types produced
    binary_name: str = ""  # executable name for binary engines
    requires_config: bool = False
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "engine_id": self.engine_id,
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "engine_type": self.engine_type.value,
            "capabilities": list(self.capabilities),
            "inputs": list(self.inputs),
            "outputs": list(self.outputs),
            "binary_name": self.binary_name,
            "requires_config": self.requires_config,
            "tags": list(self.tags),
        }


# ---------------------------------------------------------------------------
# Engine configuration
# ---------------------------------------------------------------------------

@dataclass
class EngineConfig:
    """Configuration for an engine instance."""

    engine_id: str = ""
    binary_path: str = ""          # override binary location
    timeout: float = 300.0
    concurrency: int = 1
    rate_limit: int = 0            # 0 = unlimited
    extra_args: List[str] = field(default_factory=list)
    env_vars: Dict[str, str] = field(default_factory=dict)
    api_keys: Dict[str, str] = field(default_factory=dict)
    custom: Dict[str, Any] = field(default_factory=dict)
    enabled: bool = True

    def to_dict(self) -> dict:
        return {
            "engine_id": self.engine_id,
            "binary_path": self.binary_path,
            "timeout": self.timeout,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "extra_args": list(self.extra_args),
            "env_vars": dict(self.env_vars),
            "api_keys": {k: "***" for k in self.api_keys},  # mask keys
            "custom": dict(self.custom),
            "enabled": self.enabled,
        }


# ---------------------------------------------------------------------------
# Normalized result model
# ---------------------------------------------------------------------------

@dataclass
class NormalizedResult:
    """A normalized result from an engine execution."""

    result_id: str = field(default_factory=lambda: f"res-{uuid.uuid4().hex[:12]}")
    engine_id: str = ""
    execution_id: str = ""
    data_type: str = ""            # e.g. "domains", "urls", "vulnerabilities"
    value: Any = None              # the actual data item
    raw: str = ""                  # raw output line
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "engine_id": self.engine_id,
            "execution_id": self.execution_id,
            "data_type": self.data_type,
            "value": self.value,
            "raw": self.raw,
            "metadata": dict(self.metadata),
            "timestamp": self.timestamp,
        }


@dataclass
class ExecutionResult:
    """Result of an engine execution."""

    execution_id: str = field(default_factory=lambda: f"exec-{uuid.uuid4().hex[:12]}")
    engine_id: str = ""
    status: ExecutionStatus = ExecutionStatus.PENDING
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    results: List[NormalizedResult] = field(default_factory=list)
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def duration(self) -> float:
        if self.completed_at is not None:
            return self.completed_at - self.started_at
        return time.monotonic() - self.started_at

    def to_dict(self) -> dict:
        return {
            "execution_id": self.execution_id,
            "engine_id": self.engine_id,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "exit_code": self.exit_code,
            "stdout": self.stdout[:5000],  # truncate for safety
            "stderr": self.stderr[:5000],
            "results_count": len(self.results),
            "error": self.error,
            "duration": self.duration,
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Binary execution manager
# ---------------------------------------------------------------------------

class BinaryExecutionManager:
    """Centralized binary process runner.

    All adapters use this to launch subprocesses. No adapter should
    manage subprocess logic directly.
    """

    def __init__(self, default_timeout: float = 300.0):
        self.default_timeout = default_timeout
        self._active_processes: Dict[str, subprocess.Popen] = {}
        self._lock = threading.Lock()

    def run(
        self,
        binary: str,
        args: Optional[List[str]] = None,
        timeout: Optional[float] = None,
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
        stdin_data: Optional[str] = None,
    ) -> Tuple[int, str, str]:
        """Run a binary and return (exit_code, stdout, stderr).

        Raises subprocess.TimeoutExpired on timeout (process is killed).
        """
        args = args or []
        timeout = timeout or self.default_timeout
        full_cmd = [binary] + args

        run_env = os.environ.copy()
        if env:
            run_env.update(env)

        logger.debug("running: %s (timeout=%s)", " ".join(full_cmd), timeout)

        proc = subprocess.Popen(
            full_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if stdin_data else None,
            env=run_env,
            cwd=cwd,
            text=True,
        )

        exec_id = f"proc-{uuid.uuid4().hex[:8]}"
        with self._lock:
            self._active_processes[exec_id] = proc

        try:
            stdout, stderr = proc.communicate(
                input=stdin_data, timeout=timeout
            )
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate()
            with self._lock:
                self._active_processes.pop(exec_id, None)
            raise
        finally:
            with self._lock:
                self._active_processes.pop(exec_id, None)

        return exit_code, stdout or "", stderr or ""

    def terminate(self, exec_id: str) -> bool:
        """Terminate an active process."""
        with self._lock:
            proc = self._active_processes.get(exec_id)
        if proc is not None:
            try:
                proc.kill()
                return True
            except Exception:  # noqa: BLE001
                return False
        return False

    def terminate_all(self) -> int:
        """Terminate all active processes. Returns count terminated."""
        count = 0
        with self._lock:
            procs = list(self._active_processes.values())
        for proc in procs:
            try:
                proc.kill()
                count += 1
            except Exception:  # noqa: BLE001
                pass
        return count

    def find_binary(self, name: str, search_paths: Optional[List[str]] = None) -> Optional[str]:
        """Find a binary in PATH or search_paths."""
        # check PATH first
        path = shutil.which(name)
        if path:
            return path
        # check search paths
        if search_paths:
            for sp in search_paths:
                candidate = os.path.join(sp, name)
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    return candidate
                # try with .exe on Windows
                candidate_exe = candidate + ".exe"
                if os.path.isfile(candidate_exe):
                    return candidate_exe
        return None

    def get_version(self, binary: str, version_arg: str = "--version") -> Optional[str]:
        """Get version string from a binary."""
        try:
            exit_code, stdout, stderr = self.run(
                binary, args=[version_arg], timeout=10.0
            )
            output = (stdout or stderr or "").strip()
            # take first line
            first_line = output.splitlines()[0] if output else ""
            return first_line or None
        except Exception:  # noqa: BLE001
            return None


# ---------------------------------------------------------------------------
# Output parser / normalizer interfaces
# ---------------------------------------------------------------------------

class OutputParser(ABC):
    """Base class for parsing raw engine output."""

    @abstractmethod
    def parse(self, raw_output: str, engine_id: str, execution_id: str) -> List[NormalizedResult]:
        """Parse raw output into normalized results."""
        ...

    def parse_line(self, line: str, engine_id: str, execution_id: str) -> Optional[NormalizedResult]:
        """Parse a single line. Override for line-by-line parsing."""
        return None


class PassThroughParser(OutputParser):
    """Parser that returns each non-empty line as a result."""

    def __init__(self, data_type: str = "raw"):
        self.data_type = data_type

    def parse(self, raw_output: str, engine_id: str, execution_id: str) -> List[NormalizedResult]:
        results = []
        for line in raw_output.splitlines():
            line = line.strip()
            if not line:
                continue
            results.append(NormalizedResult(
                engine_id=engine_id,
                execution_id=execution_id,
                data_type=self.data_type,
                value=line,
                raw=line,
            ))
        return results


# ---------------------------------------------------------------------------
# Engine adapter base class
# ---------------------------------------------------------------------------

class EngineAdapter(ABC):
    """Base class for all engine adapters.

    Every engine must implement this interface. The core system interacts
    only with adapters, never with binaries directly.
    """

    def __init__(
        self,
        metadata: EngineMetadata,
        config: Optional[EngineConfig] = None,
        binary_manager: Optional[BinaryExecutionManager] = None,
    ):
        self.metadata = metadata
        self.config = config or EngineConfig(engine_id=metadata.engine_id)
        self.binary_manager = binary_manager or BinaryExecutionManager()
        self._status = EngineStatus.UNKNOWN
        self._last_health_check: Optional[float] = None
        self._health_details: Dict[str, Any] = {}

    # -- identity / metadata ------------------------------------------------

    @property
    def engine_id(self) -> str:
        return self.metadata.engine_id

    @property
    def name(self) -> str:
        return self.metadata.name

    @property
    def capabilities(self) -> List[str]:
        return list(self.metadata.capabilities)

    @property
    def inputs(self) -> List[str]:
        return list(self.metadata.inputs)

    @property
    def outputs(self) -> List[str]:
        return list(self.metadata.outputs)

    def get_metadata(self) -> EngineMetadata:
        return self.metadata

    def get_config(self) -> EngineConfig:
        return self.config

    def update_config(self, config: EngineConfig) -> None:
        self.config = config

    # -- health checking -----------------------------------------------------

    def health_check(self) -> EngineStatus:
        """Check if the engine is ready to execute."""
        self._last_health_check = time.monotonic()
        try:
            status = self._do_health_check()
            self._status = status
            return status
        except Exception as exc:  # noqa: BLE001
            self._status = EngineStatus.ERROR
            self._health_details = {"error": str(exc)}
            logger.error("health check failed for %s: %s", self.engine_id, exc)
            return EngineStatus.ERROR

    @abstractmethod
    def _do_health_check(self) -> EngineStatus:
        """Perform engine-specific health check."""
        ...

    @property
    def status(self) -> EngineStatus:
        return self._status

    @property
    def health_details(self) -> Dict[str, Any]:
        return dict(self._health_details)

    # -- execution -----------------------------------------------------------

    def execute(self, inputs: Any, context: Optional[Dict[str, Any]] = None) -> ExecutionResult:
        """Execute the engine with given inputs. Returns structured result."""
        exec_result = ExecutionResult(engine_id=self.engine_id)
        exec_result.status = ExecutionStatus.RUNNING
        context = context or {}

        try:
            # build command
            binary, args, env = self._build_command(inputs, context)
            exec_result.metadata["command"] = [binary] + (args or [])

            # run binary (or internal execute)
            if self.metadata.engine_type == EngineType.BINARY:
                exit_code, stdout, stderr = self.binary_manager.run(
                    binary=binary,
                    args=args,
                    timeout=self.config.timeout,
                    env=env,
                )
                exec_result.exit_code = exit_code
                exec_result.stdout = stdout
                exec_result.stderr = stderr

                if exit_code != 0 and not stdout:
                    exec_result.status = ExecutionStatus.FAILED
                    exec_result.error = stderr or f"exit code {exit_code}"
                    exec_result.completed_at = time.monotonic()
                    return exec_result
            else:
                # internal engine: call _execute_internal
                stdout = self._execute_internal(inputs, context)
                exec_result.stdout = stdout if isinstance(stdout, str) else str(stdout)
                exec_result.exit_code = 0

            # parse output
            parser = self.get_parser()
            normalized = parser.parse(
                exec_result.stdout, self.engine_id, exec_result.execution_id
            )
            exec_result.results = normalized
            exec_result.status = ExecutionStatus.COMPLETED
            exec_result.completed_at = time.monotonic()

            # post-process
            self._post_process(exec_result, context)

        except subprocess.TimeoutExpired:
            exec_result.status = ExecutionStatus.TIMED_OUT
            exec_result.error = f"timed out after {self.config.timeout}s"
            exec_result.completed_at = time.monotonic()
            logger.warning("engine %s timed out", self.engine_id)
        except FileNotFoundError as exc:
            exec_result.status = ExecutionStatus.FAILED
            exec_result.error = f"binary not found: {exc}"
            exec_result.completed_at = time.monotonic()
            logger.error("engine %s binary not found: %s", self.engine_id, exc)
        except Exception as exc:  # noqa: BLE001
            exec_result.status = ExecutionStatus.FAILED
            exec_result.error = f"{type(exc).__name__}: {exc}"
            exec_result.completed_at = time.monotonic()
            logger.error("engine %s execution failed: %s", self.engine_id, exc, exc_info=True)

        return exec_result

    @abstractmethod
    def _build_command(self, inputs: Any, context: Dict[str, Any]) -> Tuple[str, List[str], Dict[str, str]]:
        """Build the command to execute. Returns (binary, args, env)."""
        ...

    def _execute_internal(self, inputs: Any, context: Dict[str, Any]) -> str:
        """Execute an internal (non-binary) engine. Override for internal engines."""
        raise NotImplementedError("Internal execution not implemented")

    @abstractmethod
    def get_parser(self) -> OutputParser:
        """Return the output parser for this engine."""
        ...

    def _post_process(self, result: ExecutionResult, context: Dict[str, Any]) -> None:
        """Post-process results. Override for custom logic."""
        pass

    # -- capability detection -----------------------------------------------

    def supports(self, capability: str) -> bool:
        return capability in self.metadata.capabilities

    def produces(self, data_type: str) -> bool:
        return data_type in self.metadata.outputs

    def consumes(self, data_type: str) -> bool:
        return data_type in self.metadata.inputs


# ---------------------------------------------------------------------------
# Engine registry
# ---------------------------------------------------------------------------

class EngineRegistry:
    """Central registry for engine adapters."""

    def __init__(self):
        self._adapters: Dict[str, EngineAdapter] = {}
        self._lock = threading.RLock()

    def register(self, adapter: EngineAdapter) -> None:
        """Register an engine adapter."""
        with self._lock:
            self._adapters[adapter.engine_id] = adapter
        logger.info("engine registered: %s (%s)", adapter.engine_id, adapter.name)

    def unregister(self, engine_id: str) -> bool:
        """Unregister an engine. Returns True if found."""
        with self._lock:
            if engine_id in self._adapters:
                del self._adapters[engine_id]
                logger.info("engine unregistered: %s", engine_id)
                return True
        return False

    def get(self, engine_id: str) -> Optional[EngineAdapter]:
        with self._lock:
            return self._adapters.get(engine_id)

    def list_engines(self) -> List[str]:
        with self._lock:
            return list(self._adapters.keys())

    def list_by_capability(self, capability: str) -> List[EngineAdapter]:
        with self._lock:
            return [a for a in self._adapters.values() if a.supports(capability)]

    def list_by_output(self, data_type: str) -> List[EngineAdapter]:
        with self._lock:
            return [a for a in self._adapters.values() if a.produces(data_type)]

    def list_by_input(self, data_type: str) -> List[EngineAdapter]:
        with self._lock:
            return [a for a in self._adapters.values() if a.consumes(data_type)]

    def get_metadata_all(self) -> List[dict]:
        with self._lock:
            return [a.get_metadata().to_dict() for a in self._adapters.values()]

    def health_check_all(self) -> Dict[str, EngineStatus]:
        with self._lock:
            adapters = list(self._adapters.values())
        results = {}
        for adapter in adapters:
            results[adapter.engine_id] = adapter.health_check()
        return results

    def get_status_summary(self) -> Dict[str, Any]:
        with self._lock:
            adapters = list(self._adapters.values())
        return {
            "total_engines": len(adapters),
            "ready": sum(1 for a in adapters if a.status == EngineStatus.READY),
            "not_installed": sum(1 for a in adapters if a.status == EngineStatus.NOT_INSTALLED),
            "misconfigured": sum(1 for a in adapters if a.status == EngineStatus.MISCONFIGURED),
            "error": sum(1 for a in adapters if a.status == EngineStatus.ERROR),
            "unknown": sum(1 for a in adapters if a.status == EngineStatus.UNKNOWN),
        }


# ---------------------------------------------------------------------------
# Default registry instance
# ---------------------------------------------------------------------------

_default_registry: Optional[EngineRegistry] = None
_registry_lock = threading.Lock()


def get_default_registry() -> EngineRegistry:
    global _default_registry
    with _registry_lock:
        if _default_registry is None:
            _default_registry = EngineRegistry()
        return _default_registry


def set_default_registry(registry: EngineRegistry) -> None:
    global _default_registry
    with _registry_lock:
        _default_registry = registry


# ---------------------------------------------------------------------------
# Generic binary adapter (for simple tools)
# ---------------------------------------------------------------------------

class GenericBinaryAdapter(EngineAdapter):
    """A generic adapter for simple binary tools.

    Subclass and override _build_command and get_parser for specific tools.
    """

    def __init__(
        self,
        metadata: EngineMetadata,
        config: Optional[EngineConfig] = None,
        binary_manager: Optional[BinaryExecutionManager] = None,
        command_builder: Optional[Callable[[Any, Dict[str, Any]], Tuple[str, List[str], Dict[str, str]]]] = None,
        parser: Optional[OutputParser] = None,
        health_check_fn: Optional[Callable[[], EngineStatus]] = None,
    ):
        super().__init__(metadata, config, binary_manager)
        self._command_builder = command_builder
        self._parser = parser or PassThroughParser()
        self._health_check_fn = health_check_fn

    def _resolve_binary(self) -> Optional[str]:
        """Return the configured binary file, or search PATH."""
        configured = self.config.binary_path
        if configured and os.path.isfile(configured):
            return configured
        binary = self.metadata.binary_name or self.metadata.engine_id
        return self.binary_manager.find_binary(binary)

    def _do_health_check(self) -> EngineStatus:
        if self._health_check_fn is not None:
            return self._health_check_fn()
        # Internal engines run in-process and need no external binary.
        if self.metadata.engine_type == EngineType.INTERNAL and not self.metadata.binary_name:
            self._health_details = {"internal": True}
            return EngineStatus.READY
        # default: check if binary exists
        binary = self.metadata.binary_name or self.metadata.engine_id
        path = self._resolve_binary()
        if path is None:
            self._health_details = {"error": f"binary not found: {binary}"}
            return EngineStatus.NOT_INSTALLED
        version = self.binary_manager.get_version(path)
        self._health_details = {"binary_path": path, "version": version}
        if self.metadata.version and version and self.metadata.version not in version:
            # version mismatch is a warning, not failure
            pass
        return EngineStatus.READY

    def _build_command(self, inputs: Any, context: Dict[str, Any]) -> Tuple[str, List[str], Dict[str, str]]:
        if self._command_builder is not None:
            return self._command_builder(inputs, context)
        binary = self.metadata.binary_name or self.metadata.engine_id
        path = self._resolve_binary()
        if path is None:
            raise FileNotFoundError(binary)
        args = list(self.config.extra_args)
        env = dict(self.config.env_vars)
        return path, args, env

    def get_parser(self) -> OutputParser:
        return self._parser


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_engine_registry() -> EngineRegistry:
    return EngineRegistry()


def populate_catalog_adapters(registry: Optional[EngineRegistry] = None) -> EngineRegistry:
    """Register one adapter per engine in the engine catalog.

    Keeps the platform adapter registry consistent with the engine ecosystem
    (backend registry, API endpoint, CLI and GUI Engine screen).
    """
    registry = registry or create_engine_registry()
    try:
        from ...engine_ecosystem.catalog import ENGINE_CATALOG
    except Exception:  # noqa: BLE001
        return registry
    # Bundled engine binaries live under <repo>/engines/<engine_id>/.
    engines_root = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))),
        "engines",
    )

    def _find_bundled(engine_id: str, names: Tuple[str, ...]) -> str:
        base = os.path.join(engines_root, engine_id)
        if not os.path.isdir(base):
            return ""
        for name in names:
            candidate = os.path.join(base, name)
            if os.path.isfile(candidate):
                return candidate
        for root, _dirs, files in os.walk(base):
            for name in names:
                if name in files:
                    return os.path.join(root, name)
        return ""

    for entry in ENGINE_CATALOG:
        if registry.get(entry.engine_id) is not None:
            continue
        internal = not entry.binary_names or entry.kind in ("builtin", "intel")
        metadata = EngineMetadata(
            engine_id=entry.engine_id,
            name=entry.name,
            description=entry.description,
            engine_type=(EngineType.INTERNAL if internal
                         else EngineType.BINARY),
            capabilities=list(entry.capabilities),
            outputs=list(entry.capabilities),
            binary_name=(entry.binary_names[0] if entry.binary_names else ""),
            tags=[entry.kind] if entry.kind else [],
        )
        binary_path = ""
        if not internal:
            binary_path = _find_bundled(entry.engine_id, entry.binary_names)
        # Read the bundled version marker when present.
        version_file = os.path.join(engines_root, entry.engine_id, "version.txt")
        if os.path.isfile(version_file):
            try:
                with open(version_file, encoding="utf-8") as fh:
                    version = fh.read().strip()
                if version:
                    metadata.version = version
            except OSError:
                pass
        config = EngineConfig(engine_id=entry.engine_id, binary_path=binary_path)
        # ZAP's launcher starts a JVM; do not spawn it during a health check.
        health_fn = None
        if entry.engine_id == "zap" and binary_path:
            def health_fn(_path=binary_path):
                return (EngineStatus.READY if os.path.isfile(_path)
                        else EngineStatus.NOT_INSTALLED)
        registry.register(GenericBinaryAdapter(
            metadata, config=config, health_check_fn=health_fn))
    return registry


def create_binary_manager(default_timeout: float = 300.0) -> BinaryExecutionManager:
    return BinaryExecutionManager(default_timeout=default_timeout)


__all__ = [
    "EngineAdapter",
    "EngineMetadata",
    "EngineConfig",
    "EngineCapability",
    "EngineType",
    "EngineStatus",
    "ExecutionStatus",
    "ExecutionResult",
    "NormalizedResult",
    "OutputParser",
    "PassThroughParser",
    "BinaryExecutionManager",
    "EngineRegistry",
    "GenericBinaryAdapter",
    "get_default_registry",
    "populate_catalog_adapters",
    "set_default_registry",
    "create_engine_registry",
    "create_binary_manager",
]
