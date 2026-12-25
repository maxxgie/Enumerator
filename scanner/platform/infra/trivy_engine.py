"""Trivy External Engine Integration.

Integrates Trivy into Enumerator as an external infrastructure and dependency
intelligence engine adapter. Trivy remains responsible for vulnerability scanning
of containers, packages, and configurations. Enumerator handles execution
orchestration, result normalization, and workflow integration.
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

logger = logging.getLogger("enumerator.infra.trivy")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class TrivyProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


class TrivyStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Trivy configuration
# ---------------------------------------------------------------------------

@dataclass
class TrivyConfig:
    """Trivy engine configuration."""

    trivy_path: str = ""
    timeout: int = 300
    # scan types
    container_scan: bool = True
    fs_scan: bool = True
    # output
    json_output: bool = True
    # severity
    severity: str = "HIGH"
    # concurrency
    concurrency: int = 5

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "trivy_path": self.trivy_path,
            "timeout": self.timeout,
            "container_scan": self.container_scan,
            "fs_scan": self.fs_scan,
            "json_output": self.json_output,
            "severity": self.severity,
            "concurrency": self.concurrency,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            return False, "severity must be LOW, MEDIUM, HIGH, or CRITICAL"
        return True, ""


# ---------------------------------------------------------------------------
# Trivy result models
# ---------------------------------------------------------------------------

@dataclass
class TrivyVulnerability:
    """A vulnerability found by Trivy."""

    vulnerability_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    vulnerability_type: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    severity: str = ""
    title: str = ""
    description: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "vulnerability_id": self.vulnerability_id,
            "target": self.target,
            "vulnerability_type": self.vulnerability_type,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "metadata": dict(self.metadata),
        }


@dataclass
class TrivyResult:
    """A raw Trivy scan result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    vulnerabilities: List[TrivyVulnerability] = field(default_factory=list)
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "target": self.target,
            "vulnerability_count": len(self.vulnerabilities),
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class TrivyScanResult:
    """Result of a Trivy scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: TrivyProfile = TrivyProfile.QUICK
    status: TrivyStatus = TrivyStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[TrivyResult] = field(default_factory=list)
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
# Trivy installation detector
# ---------------------------------------------------------------------------

class TrivyInstallationDetector:
    """Detect Trivy installation on the system."""

    TRIVY_BINARY_NAMES = ["trivy", "trivy.exe"]

    def __init__(self, config: Optional[TrivyConfig] = None):
        self.config = config or TrivyConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Trivy. Returns (found, path, version)."""
        if self.config.trivy_path and os.path.exists(self.config.trivy_path):
            return True, self.config.trivy_path, "unknown"

        for name in self.TRIVY_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                return True, path, "unknown"

        common_paths = [
            os.path.join(os.path.expanduser("~"), ".local", "bin", "trivy"),
            "/usr/local/bin/trivy",
            "/usr/bin/trivy",
            "C:\\tools\\trivy\\trivy.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                return True, p, "unknown"

        return False, "", ""


# ---------------------------------------------------------------------------
# Trivy adapter
# ---------------------------------------------------------------------------

class TrivyAdapter:
    """Adapter for Trivy. Hides Trivy-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[TrivyConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or TrivyConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = TrivyStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = TrivyInstallationDetector(self.config)

        found, path, version = self._detector.detect()
        if found:
            self._status = TrivyStatus.INSTALLED
            self.config.trivy_path = path
            self._version = version
        else:
            self._status = TrivyStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> TrivyStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (TrivyStatus.NOT_INSTALLED, TrivyStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "trivy",
            "name": "Trivy",
            "type": "external_engine",
            "category": "infrastructure_intelligence",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "container_vulnerability_scan",
                "filesystem_scan",
                "dependency_scan",
            ],
            "config": self.config.to_dict(),
        }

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
        return True, f"Trivy {self.version}"

    # -- execution --

    def scan(self, targets: List[str], profile: TrivyProfile = TrivyProfile.QUICK,
             context: Optional[Dict[str, Any]] = None) -> TrivyScanResult:
        """Run a Trivy scan. Returns scan result."""
        context = context or {}
        result = TrivyScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = TrivyStatus.ERROR
            result.errors.append("Trivy is not installed")
            return result

        result.status = TrivyStatus.RUNNING

        try:
            output_file = tempfile_file = None
            try:
                import tempfile
                tempfile_file = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
                for t in targets:
                    tempfile_file.write(t + "\n")
                tempfile_file.close()
                output_file = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
                output_file.close()

                cmd = [self.config.trivy_path]
                cmd.extend(["--format", "json"])
                cmd.extend(["--severity", self.config.severity])
                cmd.extend(["-f", output_file.name])

                cmd.extend(tempfile_file.name if tempfile_file else targets)

                proc = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=self.config.timeout,
                )

                self._parse_output(output_file.name if output_file else "", result)

                if proc.returncode != 0 and proc.stderr:
                    result.errors.append(proc.stderr[:500])

                result.status = TrivyStatus.STOPPED
                result.completed_at = time.monotonic()
            finally:
                if tempfile_file and os.path.exists(tempfile_file.name):
                    try:
                        os.remove(tempfile_file.name)
                    except Exception:  # noqa: BLE001
                        pass
                if output_file and os.path.exists(output_file.name):
                    try:
                        os.remove(output_file.name)
                    except Exception:  # noqa: BLE001
                        pass
        except subprocess.TimeoutExpired:
            result.status = TrivyStatus.ERROR
            result.errors.append(f"scan timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = TrivyStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("trivy scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("trivy_scan_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "vulns": len(result.results)})

        return result

    def _parse_output(self, output_file: str, result: TrivyScanResult) -> None:
        """Parse Trivy JSON output."""
        try:
            with open(output_file, "r") as f:
                data = json.load(f)
            for item in data:
                vuln = TrivyVulnerability(
                    target=item.get("Target", ""),
                    vulnerability_type=item.get("VulnerabilityType", ""),
                    installed_version=item.get("InstalledVersion", ""),
                    fixed_version=item.get("FixedVersion", ""),
                    severity=item.get("Severity", self.config.severity),
                    title=item.get("Title", ""),
                    description=item.get("Description", ""),
                    metadata=item.get("VulnerabilityID", {}),
                )
                result.results.append(vuln)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"JSON parse failed: {exc}")
            logger.error("Trivy JSON parse failed: %s", exc)


# ---------------------------------------------------------------------------
# Trivy normalizer
# ---------------------------------------------------------------------------

class TrivyNormalizer:
    """Normalize Trivy results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: TrivyResult, scan_result: TrivyScanResult) -> Dict[str, Any]:
        """Normalize a Trivy result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "target": result.target,
            "vulnerability_count": len(result.vulnerabilities),
            "vulnerabilities": [v.to_dict() for v in result.vulnerabilities],
            "source_engine": "trivy",
            "scan_id": scan_result.scan_id,
            "timestamp": result.timestamp,
        }

    def normalize_scan(self, scan_result: TrivyScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Trivy workflow integration
# ---------------------------------------------------------------------------

class TrivyWorkflowIntegration:
    """Integrate Trivy into the workflow engine."""

    def __init__(self, adapter: TrivyAdapter, normalizer: Optional[TrivyNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or TrivyNormalizer()

    def create_trivy_task(self, targets: List[str],
                          profile: TrivyProfile = TrivyProfile.QUICK,
                          parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Trivy."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Trivy {profile.value.title()} Scan",
            "task_type": "trivy_scan",
            "engine_id": "trivy",
            "action": f"trivy_{profile.value}_scan",
            "parameters": params,
            "engine": "trivy",
        }

    def execute_trivy_task(self, targets: List[str],
                           profile: TrivyProfile = TrivyProfile.QUICK,
                           context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Trivy scan task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.scan(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (TrivyStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_trivy_stage(self, targets: List[str],
                        profile: TrivyProfile = TrivyProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with Trivy tasks."""
        return {
            "name": "Trivy Scan",
            "description": "Trivy infrastructure vulnerability scanning",
            "tasks": [self.create_trivy_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Trivy execution worker
# ---------------------------------------------------------------------------

class TrivyWorker:
    """Worker for executing Trivy scans through the worker system."""

    def __init__(self, worker_id: str, adapter: TrivyAdapter,
                 normalizer: Optional[TrivyNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or TrivyNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: TrivyProfile = TrivyProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> TrivyScanResult:
        """Execute a Trivy scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.scan(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Trivy worker %s error: %s", self.worker_id, exc)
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

def create_trivy_config(**kwargs) -> TrivyConfig:
    return TrivyConfig(**kwargs)


def create_trivy_adapter(config: Optional[TrivyConfig] = None, **kwargs) -> TrivyAdapter:
    return TrivyAdapter(config=config, **kwargs)


def create_trivy_normalizer() -> TrivyNormalizer:
    return TrivyNormalizer()


def create_trivy_workflow_integration(adapter: TrivyAdapter) -> TrivyWorkflowIntegration:
    return TrivyWorkflowIntegration(adapter=adapter)


def create_trivy_worker(worker_id: str, adapter: TrivyAdapter) -> TrivyWorker:
    return TrivyWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "TrivyProfile", "TrivyStatus", "TrivyConfig", "TrivyVulnerability", "TrivyResult", "TrivyScanResult",
    "TrivyInstallationDetector", "TrivyAdapter",
    "TrivyNormalizer", "TrivyWorkflowIntegration", "TrivyWorker",
    "create_trivy_config", "create_trivy_adapter", "create_trivy_normalizer",
    "create_trivy_workflow_integration", "create_trivy_worker",
]
