"""MassDNS External Engine Integration.

Integrates MassDNS into Enumerator as an external high-performance DNS
resolution engine adapter. MassDNS remains responsible for DNS resolution.
Enumerator handles execution orchestration, result normalization, and
workflow integration.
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

logger = logging.getLogger("enumerator.infra.massdns")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class MassDnsProfile(str, Enum):
    FAST = "fast"
    FULL = "full"
    CUSTOM = "custom"


class MassDnsStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# MassDNS configuration
# ---------------------------------------------------------------------------

@dataclass
class MassDnsConfig:
    """MassDNS engine configuration."""

    massdns_path: str = ""
    timeout: int = 300
    resolvers_file: str = ""
    # output
    json_output: bool = False
    # concurrency
    concurrency: int = 10000
    # retries
    retries: int = 2

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "massdns_path": self.massdns_path,
            "timeout": self.timeout,
            "resolvers_file": self.resolvers_file,
            "json_output": self.json_output,
            "concurrency": self.concurrency,
            "retries": self.retries,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        return True, ""


# ---------------------------------------------------------------------------
# MassDNS result models
# ---------------------------------------------------------------------------

@dataclass
class MassDnsResult:
    """A raw MassDNS resolution result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    query: str = ""
    record_type: str = "A"
    response: str = ""
    status: str = ""
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "query": self.query,
            "record_type": self.record_type,
            "response": self.response,
            "status": self.status,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class MassDnsScanResult:
    """Result of a MassDNS scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: MassDnsProfile = MassDnsProfile.FAST
    status: MassDnsStatus = MassDnsStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[MassDnsResult] = field(default_factory=list)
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
# MassDNS installation detector
# ---------------------------------------------------------------------------

class MassDnsInstallationDetector:
    """Detect MassDNS installation on the system."""

    MASSDNS_BINARY_NAMES = ["massdns", "massdns.exe"]

    def __init__(self, config: Optional[MassDnsConfig] = None):
        self.config = config or MassDnsConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect MassDNS. Returns (found, path, version)."""
        if self.config.massdns_path and os.path.exists(self.config.massdns_path):
            return True, self.config.massdns_path, "unknown"

        for name in self.MASSDNS_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                return True, path, "unknown"

        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "massdns"),
            "/usr/local/bin/massdns",
            "/usr/bin/massdns",
            "C:\\tools\\massdns\\massdns.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                return True, p, "unknown"

        return False, "", ""


# ---------------------------------------------------------------------------
# MassDNS adapter
# ---------------------------------------------------------------------------

class MassDnsAdapter:
    """Adapter for MassDNS. Hides MassDNS-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[MassDnsConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or MassDnsConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = MassDnsStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = MassDnsInstallationDetector(self.config)

        found, path, version = self._detector.detect()
        if found:
            self._status = MassDnsStatus.INSTALLED
            self.config.massdns_path = path
            self._version = version
        else:
            self._status = MassDnsStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> MassDnsStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (MassDnsStatus.NOT_INSTALLED, MassDnsStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "massdns",
            "name": "MassDNS",
            "type": "external_engine",
            "category": "dns_resolution",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "high_performance_dns", "bulk_resolution",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def resolve(self, targets: List[str], profile: MassDnsProfile = MassDnsProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> MassDnsScanResult:
        """Resolve DNS for targets using MassDNS. Returns scan result."""
        context = context or {}
        result = MassDnsScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = MassDnsStatus.ERROR
            result.errors.append("MassDNS is not installed")
            return result

        result.status = MassDnsStatus.RUNNING

        try:
            import tempfile
            # write targets to file
            tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
            for t in targets:
                tf.write(t + "\n")
            tf.close()

            cmd = [self.config.massdns_path]
            cmd.extend(["-r", self.config.resolvers_file or "/etc/resolv.conf"])
            cmd.extend(["-t", "A"])
            cmd.extend(["-o", "S" if not self.config.json_output else "J"])
            cmd.append(tf.name)

            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout,
            )

            self._parse_output(proc.stdout, result)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = MassDnsStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = MassDnsStatus.ERROR
            result.errors.append(f"resolution timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = MassDnsStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("MassDNS resolution failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("massdns_resolve_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "results": len(result.results)})

        return result

    def _parse_output(self, output: str, result: MassDnsScanResult) -> None:
        """Parse MassDNS output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            # MassDNS output format: query.type response status
            parts = line.split()
            if len(parts) >= 3:
                mr = MassDnsResult(
                    query=parts[0].rstrip("."),
                    record_type=parts[1] if len(parts) > 1 else "A",
                    response=parts[2] if len(parts) > 2 else "",
                    status=parts[3] if len(parts) > 3 else "NOERROR",
                )
                result.results.append(mr)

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
        return True, f"MassDNS {self.version}"


# ---------------------------------------------------------------------------
# MassDNS normalizer
# ---------------------------------------------------------------------------

class MassDnsNormalizer:
    """Normalize MassDNS results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: MassDnsResult, scan_result: MassDnsScanResult) -> Dict[str, Any]:
        """Normalize a MassDNS result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "query": result.query,
            "record_type": result.record_type,
            "response": result.response,
            "status": result.status,
            "source_engine": "massdns",
            "scan_id": scan_result.scan_id,
        }

    def normalize_scan(self, scan_result: MassDnsScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# MassDNS workflow integration
# ---------------------------------------------------------------------------

class MassDnsWorkflowIntegration:
    """Integrate MassDNS into the workflow engine."""

    def __init__(self, adapter: MassDnsAdapter, normalizer: Optional[MassDnsNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or MassDnsNormalizer()

    def create_massdns_task(self, targets: List[str],
                            profile: MassDnsProfile = MassDnsProfile.FAST,
                            parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for MassDNS."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"MassDNS {profile.value.title()} Resolution",
            "task_type": "massdns_resolve",
            "engine_id": "massdns",
            "action": f"massdns_{profile.value}_resolve",
            "parameters": params,
            "engine": "massdns",
        }

    def execute_massdns_task(self, targets: List[str],
                             profile: MassDnsProfile = MassDnsProfile.FAST,
                             context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a MassDNS resolution task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.resolve(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (MassDnsStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_massdns_stage(self, targets: List[str],
                          profile: MassDnsProfile = MassDnsProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with MassDNS tasks."""
        return {
            "name": "MassDNS Resolution",
            "description": "MassDNS high-performance DNS resolution",
            "tasks": [self.create_massdns_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# MassDNS execution worker
# ---------------------------------------------------------------------------

class MassDnsWorker:
    """Worker for executing MassDNS resolution through the worker system."""

    def __init__(self, worker_id: str, adapter: MassDnsAdapter,
                 normalizer: Optional[MassDnsNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or MassDnsNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: MassDnsProfile = MassDnsProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> MassDnsScanResult:
        """Execute a MassDNS resolution."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.resolve(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("MassDNS worker %s error: %s", self.worker_id, exc)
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

def create_massdns_config(**kwargs) -> MassDnsConfig:
    return MassDnsConfig(**kwargs)


def create_massdns_adapter(config: Optional[MassDnsConfig] = None, **kwargs) -> MassDnsAdapter:
    return MassDnsAdapter(config=config, **kwargs)


def create_massdns_normalizer() -> MassDnsNormalizer:
    return MassDnsNormalizer()


def create_massdns_workflow_integration(adapter: MassDnsAdapter) -> MassDnsWorkflowIntegration:
    return MassDnsWorkflowIntegration(adapter=adapter)


def create_massdns_worker(worker_id: str, adapter: MassDnsAdapter) -> MassDnsWorker:
    return MassDnsWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "MassDnsProfile", "MassDnsStatus", "MassDnsConfig", "MassDnsResult", "MassDnsScanResult",
    "MassDnsInstallationDetector", "MassDnsAdapter",
    "MassDnsNormalizer", "MassDnsWorkflowIntegration", "MassDnsWorker",
    "create_massdns_config", "create_massdns_adapter", "create_massdns_normalizer",
    "create_massdns_workflow_integration", "create_massdns_worker",
]
