"""Subfinder External Engine Integration.

Integrates Subfinder into Enumerator as an external passive subdomain
discovery engine adapter. Subfinder remains responsible for subdomain
enumeration. Enumerator handles execution orchestration, result normalization,
and workflow integration.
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

logger = logging.getLogger("enumerator.infra.subfinder")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class SubfinderProfile(str, Enum):
    FAST = "fast"
    FULL = "full"
    CUSTOM = "custom"


class SubfinderStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Subfinder configuration
# ---------------------------------------------------------------------------

@dataclass
class SubfinderConfig:
    """Subfinder engine configuration."""

    subfinder_path: str = ""
    timeout: int = 120
    all_sources: bool = False
    recursive: bool = False
    # output
    json_output: bool = True
    # concurrency
    concurrency: int = 10
    # rate limit
    rate_limit: int = 10
    # max time
    max_time: int = 10

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "subfinder_path": self.subfinder_path,
            "timeout": self.timeout,
            "all_sources": self.all_sources,
            "recursive": self.recursive,
            "json_output": self.json_output,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "max_time": self.max_time,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.max_time < 1:
            return False, "max_time must be >= 1"
        return True, ""


# ---------------------------------------------------------------------------
# Subfinder result models
# ---------------------------------------------------------------------------

@dataclass
class SubfinderResult:
    """A raw subfinder discovery result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    subdomain: str = ""
    source: str = ""
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "subdomain": self.subdomain,
            "source": self.source,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class SubfinderScanResult:
    """Result of a subfinder scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    profile: SubfinderProfile = SubfinderProfile.FAST
    status: SubfinderStatus = SubfinderStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[SubfinderResult] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "profile": self.profile.value,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "result_count": len(self.results),
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Subfinder installation detector
# ---------------------------------------------------------------------------

class SubfinderInstallationDetector:
    """Detect Subfinder installation on the system."""

    SUBFINDER_BINARY_NAMES = ["subfinder", "subfinder.exe"]

    def __init__(self, config: Optional[SubfinderConfig] = None):
        self.config = config or SubfinderConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Subfinder. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.subfinder_path and os.path.exists(self.config.subfinder_path):
            version = self._get_version(self.config.subfinder_path)
            return True, self.config.subfinder_path, version

        # 2. Check PATH
        for name in self.SUBFINDER_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "subfinder"),
            "/usr/local/bin/subfinder",
            "/usr/bin/subfinder",
            "C:\\tools\\subfinder\\subfinder.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get Subfinder version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "subfinder" in line.lower():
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
# Subfinder adapter
# ---------------------------------------------------------------------------

class SubfinderAdapter:
    """Adapter for Subfinder. Hides Subfinder-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[SubfinderConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or SubfinderConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = SubfinderStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = SubfinderInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = SubfinderStatus.INSTALLED
            self.config.subfinder_path = path
            self._version = version
        else:
            self._status = SubfinderStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> SubfinderStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (SubfinderStatus.NOT_INSTALLED, SubfinderStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "subfinder",
            "name": "ProjectDiscovery Subfinder",
            "type": "external_engine",
            "category": "subdomain_discovery",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "passive_subdomain_discovery", "dns_intelligence",
                "source_aggregation",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def enumerate_subdomains(self, target: str, profile: SubfinderProfile = SubfinderProfile.FAST,
                             context: Optional[Dict[str, Any]] = None) -> SubfinderScanResult:
        """Enumerate subdomains for a target. Returns scan result."""
        context = context or {}
        result = SubfinderScanResult(target=target, profile=profile)

        if not self.is_installed:
            result.status = SubfinderStatus.ERROR
            result.errors.append("Subfinder is not installed")
            return result

        result.status = SubfinderStatus.RUNNING

        try:
            cmd = [self.config.subfinder_path]

            # target
            cmd.extend(["-d", target])

            # profile-based flags
            if profile == SubfinderProfile.FAST:
                cmd.append("-silent")
            elif profile == SubfinderProfile.FULL:
                cmd.append("-all")
                cmd.append("-recursive")

            # all sources
            if self.config.all_sources:
                cmd.append("-all")

            # recursive
            if self.config.recursive:
                cmd.append("-recursive")

            # json output
            if self.config.json_output:
                cmd.append("-json")

            # concurrency
            cmd.extend(["-c", str(self.config.concurrency)])

            # rate limit
            cmd.extend(["-rate-limit", str(self.config.rate_limit)])

            # max time
            cmd.extend(["-max-time", str(self.config.max_time)])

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

            result.status = SubfinderStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = SubfinderStatus.ERROR
            result.errors.append(f"enumeration timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = SubfinderStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("subfinder enumeration failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("subfinder_enum_completed", resource=target,
                                  details={"profile": profile.value, "results": len(result.results)})

        return result

    def _parse_output(self, output: str, result: SubfinderScanResult) -> None:
        """Parse Subfinder JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                sr = SubfinderResult(
                    subdomain=data.get("host", data.get("subdomain", "")),
                    source=data.get("source", ""),
                    timestamp=data.get("timestamp", ""),
                    metadata=data.get("meta", {}),
                )
                if sr.subdomain:
                    result.results.append(sr)
            except json.JSONDecodeError:
                # plain text subdomain
                if "." in line and not line.startswith("{"):
                    result.results.append(SubfinderResult(subdomain=line.strip()))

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
            return True, f"Subfinder {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Subfinder normalizer
# ---------------------------------------------------------------------------

class SubfinderNormalizer:
    """Normalize Subfinder results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: SubfinderResult, scan_result: SubfinderScanResult) -> Dict[str, Any]:
        """Normalize a Subfinder result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "subdomain": result.subdomain,
            "source": result.source,
            "timestamp": result.timestamp,
            "parent_domain": scan_result.target,
            "source_engine": "subfinder",
            "scan_id": scan_result.scan_id,
            "metadata": dict(result.metadata),
        }

    def normalize_scan(self, scan_result: SubfinderScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        seen = set()
        for r in scan_result.results:
            if r.subdomain in seen:
                continue
            seen.add(r.subdomain)
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Subfinder workflow integration
# ---------------------------------------------------------------------------

class SubfinderWorkflowIntegration:
    """Integrate Subfinder into the workflow engine."""

    def __init__(self, adapter: SubfinderAdapter, normalizer: Optional[SubfinderNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or SubfinderNormalizer()

    def create_subfinder_task(self, target: str,
                              profile: SubfinderProfile = SubfinderProfile.FAST,
                              parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Subfinder."""
        params = parameters or {}
        params["target"] = target
        params["profile"] = profile.value
        return {
            "name": f"Subfinder {profile.value.title()} Enumeration",
            "task_type": "subfinder_enum",
            "engine_id": "subfinder",
            "action": f"subfinder_{profile.value}_enum",
            "parameters": params,
            "engine": "subfinder",
        }

    def execute_subfinder_task(self, target: str,
                               profile: SubfinderProfile = SubfinderProfile.FAST,
                               context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Subfinder enumeration task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.enumerate_subdomains(target, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (SubfinderStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "target": target,
            "profile": profile.value,
            "subdomain_count": len(scan_result.results),
            "unique_count": len(normalized),
            "subdomains": [r.subdomain for r in scan_result.results],
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_subfinder_stage(self, target: str,
                            profile: SubfinderProfile = SubfinderProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with Subfinder tasks."""
        return {
            "name": "Subfinder Enumeration",
            "description": "Subfinder passive subdomain discovery",
            "tasks": [self.create_subfinder_task(target, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Subfinder execution worker
# ---------------------------------------------------------------------------

class SubfinderWorker:
    """Worker for executing Subfinder enumeration through the worker system."""

    def __init__(self, worker_id: str, adapter: SubfinderAdapter,
                 normalizer: Optional[SubfinderNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or SubfinderNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, target: str, profile: SubfinderProfile = SubfinderProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> SubfinderScanResult:
        """Execute a Subfinder enumeration."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.enumerate_subdomains(target, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Subfinder worker %s error: %s", self.worker_id, exc)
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

def create_subfinder_config(**kwargs) -> SubfinderConfig:
    return SubfinderConfig(**kwargs)


def create_subfinder_adapter(config: Optional[SubfinderConfig] = None, **kwargs) -> SubfinderAdapter:
    return SubfinderAdapter(config=config, **kwargs)


def create_subfinder_normalizer() -> SubfinderNormalizer:
    return SubfinderNormalizer()


def create_subfinder_workflow_integration(adapter: SubfinderAdapter) -> SubfinderWorkflowIntegration:
    return SubfinderWorkflowIntegration(adapter=adapter)


def create_subfinder_worker(worker_id: str, adapter: SubfinderAdapter) -> SubfinderWorker:
    return SubfinderWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "SubfinderProfile", "SubfinderStatus", "SubfinderConfig", "SubfinderResult", "SubfinderScanResult",
    "SubfinderInstallationDetector", "SubfinderAdapter",
    "SubfinderNormalizer", "SubfinderWorkflowIntegration", "SubfinderWorker",
    "create_subfinder_config", "create_subfinder_adapter", "create_subfinder_normalizer",
    "create_subfinder_workflow_integration", "create_subfinder_worker",
]
