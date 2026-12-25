"""Naabu External Engine Integration.

Integrates Naabu into Enumerator as an external fast port discovery engine
adapter. Naabu remains responsible for port scanning. Enumerator handles
execution orchestration, result normalization, and workflow integration.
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
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.naabu")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class NaabuProfile(str, Enum):
    FAST = "fast"
    FULL = "full"
    CUSTOM = "custom"


class NaabuStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Naabu configuration
# ---------------------------------------------------------------------------

@dataclass
class NaabuConfig:
    """Naabu engine configuration."""

    naabu_path: str = ""
    timeout: int = 300
    # ports
    top_ports: str = "1000"
    ports: str = ""
    exclude_ports: str = ""
    # scan options
    syn_scan: bool = True
    connect_scan: bool = False
    # concurrency
    concurrency: int = 1000
    rate_limit: int = 1000
    retries: int = 1
    # output
    json_output: bool = True
    # host discovery
    host_discovery: bool = False

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "naabu_path": self.naabu_path,
            "timeout": self.timeout,
            "top_ports": self.top_ports,
            "ports": self.ports,
            "exclude_ports": self.exclude_ports,
            "syn_scan": self.syn_scan,
            "connect_scan": self.connect_scan,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "retries": self.retries,
            "json_output": self.json_output,
            "host_discovery": self.host_discovery,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.retries < 0:
            return False, "retries must be >= 0"
        return True, ""


# ---------------------------------------------------------------------------
# Naabu result models
# ---------------------------------------------------------------------------

@dataclass
class NaabuResult:
    """A raw Naabu port discovery result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    host: str = ""
    ip: str = ""
    port: int = 0
    protocol: str = "tcp"
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
            "protocol": self.protocol,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class NaabuScanResult:
    """Result of a Naabu scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: NaabuProfile = NaabuProfile.FAST
    status: NaabuStatus = NaabuStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[NaabuResult] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "targets": list(self.targets),
            "profile": self.profile.value,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result_count": len(self.results),
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Naabu installation detector
# ---------------------------------------------------------------------------

class NaabuInstallationDetector:
    """Detect Naabu installation on the system."""

    NAABU_BINARY_NAMES = ["naabu", "naabu.exe"]

    def __init__(self, config: Optional[NaabuConfig] = None):
        self.config = config or NaabuConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Naabu. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.naabu_path and os.path.exists(self.config.naabu_path):
            version = self._get_version(self.config.naabu_path)
            return True, self.config.naabu_path, version

        # 2. Check PATH
        for name in self.NAABU_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "naabu"),
            "/usr/local/bin/naabu",
            "/usr/bin/naabu",
            "C:\\tools\\naabu\\naabu.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get Naabu version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "naabu" in line.lower():
                    parts = line.split()
                    for p in parts:
                        if "." in p and any(c.isdigit() for c in p):
                            return p.strip().rstrip(",")
            lines = output.strip().split("\n")
            if lines:
                return lines[0].strip()
            return "unknown"
        except Exception:  # noqa: BLE001
            return "unknown"


# ---------------------------------------------------------------------------
# Naabu adapter
# ---------------------------------------------------------------------------

class NaabuAdapter:
    """Adapter for Naabu. Hides Naabu-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[NaabuConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or NaabuConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = NaabuStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = NaabuInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = NaabuStatus.INSTALLED
            self.config.naabu_path = path
            self._version = version
        else:
            self._status = NaabuStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> NaabuStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (NaabuStatus.NOT_INSTALLED, NaabuStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "naabu",
            "name": "ProjectDiscovery Naabu",
            "type": "external_engine",
            "category": "port_discovery",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "fast_port_scan", "syn_scan", "connect_scan",
                "top_ports", "custom_ports",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def scan_ports(self, targets: List[str], profile: NaabuProfile = NaabuProfile.FAST,
                   context: Optional[Dict[str, Any]] = None) -> NaabuScanResult:
        """Scan ports for targets. Returns scan result."""
        context = context or {}
        result = NaabuScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = NaabuStatus.ERROR
            result.errors.append("Naabu is not installed")
            return result

        result.status = NaabuStatus.RUNNING

        try:
            cmd = [self.config.naabu_path]

            # targets
            if len(targets) == 1:
                cmd.extend(["-host", targets[0]])
            else:
                import tempfile
                tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
                for t in targets:
                    tf.write(t + "\n")
                tf.close()
                cmd.extend(["-l", tf.name])

            # ports
            if self.config.ports:
                cmd.extend(["-p", self.config.ports])
            elif self.config.top_ports:
                cmd.extend(["-top-ports", self.config.top_ports])

            # exclude ports
            if self.config.exclude_ports:
                cmd.extend(["-exclude-ports", self.config.exclude_ports])

            # scan type
            if self.config.syn_scan:
                cmd.append("-s")
            if self.config.connect_scan:
                cmd.append("-connect")

            # host discovery
            if self.config.host_discovery:
                cmd.append("-host-discovery")

            # concurrency
            cmd.extend(["-c", str(self.config.concurrency)])

            # rate limit
            cmd.extend(["-rate", str(self.config.rate_limit)])

            # retries
            cmd.extend(["-retries", str(self.config.retries)])

            # json output
            if self.config.json_output:
                cmd.append("-json")

            # timeout
            cmd.extend(["-timeout", str(self.config.timeout)])

            # execute
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout + 30,
            )

            # parse output
            self._parse_output(proc.stdout, result)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = NaabuStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = NaabuStatus.ERROR
            result.errors.append(f"scan timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = NaabuStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("naabu scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("naabu_scan_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "results": len(result.results)})

        return result

    def _parse_output(self, output: str, result: NaabuScanResult) -> None:
        """Parse Naabu JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                nr = NaabuResult(
                    host=data.get("host", ""),
                    ip=data.get("ip", ""),
                    port=int(data.get("port", 0)),
                    protocol=data.get("protocol", "tcp"),
                    timestamp=data.get("timestamp", ""),
                )
                if nr.port > 0:
                    result.results.append(nr)
            except json.JSONDecodeError:
                continue

    # -- configuration --

    def update_config(self, updates: Dict[str, Any]) -> Tuple[bool, str]:
        for key, value in updates.items():
            if hasattr(self.config, key):
                setattr(self.config, key, value)
        ok, err = self.config.validate()
        if not ok:
            return False, err
        return True, ""

    def get_config(self) -> Dict[str, Any]:
        return self.config.to_dict()

    def health_check(self) -> Tuple[bool, str]:
        if not self.is_installed:
            return False, "not installed"
        try:
            v = self.version
            return True, f"Naabu {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Naabu normalizer
# ---------------------------------------------------------------------------

class NaabuNormalizer:
    """Normalize Naabu results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: NaabuResult, scan_result: NaabuScanResult) -> Dict[str, Any]:
        """Normalize a Naabu result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "host": result.host,
            "ip": result.ip,
            "port": result.port,
            "protocol": result.protocol,
            "timestamp": result.timestamp,
            "source_engine": "naabu",
            "scan_id": scan_result.scan_id,
        }

    def normalize_scan(self, scan_result: NaabuScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Naabu workflow integration
# ---------------------------------------------------------------------------

class NaabuWorkflowIntegration:
    """Integrate Naabu into the workflow engine."""

    def __init__(self, adapter: NaabuAdapter, normalizer: Optional[NaabuNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or NaabuNormalizer()

    def create_naabu_task(self, targets: List[str],
                          profile: NaabuProfile = NaabuProfile.FAST,
                          parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Naabu."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Naabu {profile.value.title()} Port Scan",
            "task_type": "naabu_scan",
            "engine_id": "naabu",
            "action": f"naabu_{profile.value}_scan",
            "parameters": params,
            "engine": "naabu",
        }

    def execute_naabu_task(self, targets: List[str],
                           profile: NaabuProfile = NaabuProfile.FAST,
                           context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Naabu scan task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.scan_ports(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (NaabuStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "port_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_naabu_stage(self, targets: List[str],
                        profile: NaabuProfile = NaabuProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with Naabu tasks."""
        return {
            "name": "Naabu Port Scan",
            "description": "Naabu fast port discovery",
            "tasks": [self.create_naabu_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Naabu execution worker
# ---------------------------------------------------------------------------

class NaabuWorker:
    """Worker for executing Naabu scans through the worker system."""

    def __init__(self, worker_id: str, adapter: NaabuAdapter,
                 normalizer: Optional[NaabuNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or NaabuNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: NaabuProfile = NaabuProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> NaabuScanResult:
        """Execute a Naabu scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.scan_ports(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Naabu worker %s error: %s", self.worker_id, exc)
            raise

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "worker_id": self.worker_id,
                "processed": self._processed,
                "errors": self._errors,
            }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_naabu_config(**kwargs) -> NaabuConfig:
    return NaabuConfig(**kwargs)


def create_naabu_adapter(config: Optional[NaabuConfig] = None, **kwargs) -> NaabuAdapter:
    return NaabuAdapter(config=config, **kwargs)


def create_naabu_normalizer() -> NaabuNormalizer:
    return NaabuNormalizer()


def create_naabu_workflow_integration(adapter: NaabuAdapter) -> NaabuWorkflowIntegration:
    return NaabuWorkflowIntegration(adapter=adapter)


def create_naabu_worker(worker_id: str, adapter: NaabuAdapter) -> NaabuWorker:
    return NaabuWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "NaabuProfile", "NaabuStatus", "NaabuConfig", "NaabuResult", "NaabuScanResult",
    "NaabuInstallationDetector", "NaabuAdapter",
    "NaabuNormalizer", "NaabuWorkflowIntegration", "NaabuWorker",
    "create_naabu_config", "create_naabu_adapter", "create_naabu_normalizer",
    "create_naabu_workflow_integration", "create_naabu_worker",
]
