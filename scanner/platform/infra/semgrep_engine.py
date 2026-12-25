"""Semgrep External Engine Integration.

Integrates Semgrep into Enumerator as an external source code security analysis
engine adapter. Semgrep remains responsible for static analysis and rule matching.
Enumerator handles execution orchestration, result normalization, and workflow
integration.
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

logger = logging.getLogger("enumerator.infra.semgrep")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class SemgrepProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


class SemgrepStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Semgrep configuration
# ---------------------------------------------------------------------------

@dataclass
class SemgrepConfig:
    """Semgrep engine configuration."""

    semgrep_path: str = ""
    timeout: int = 300
    rules: str = "auto"
    json_output: bool = True
    severity: str = "high"
    concurrency: int = 5
    max_target_bytes: int = 1024 * 1024

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "semgrep_path": self.semgrep_path,
            "timeout": self.timeout,
            "rules": self.rules,
            "json_output": self.json_output,
            "severity": self.severity,
            "concurrency": self.concurrency,
            "max_target_bytes": self.max_target_bytes,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.severity not in ("low", "medium", "high", "critical"):
            return False, "severity must be low, medium, high, or critical"
        return True, ""


# ---------------------------------------------------------------------------
# Semgrep result models
# ---------------------------------------------------------------------------

@dataclass
class SemgrepFinding:
    """A finding from Semgrep."""

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    rule_id: str = ""
    severity: str = ""
    message: str = ""
    line_start: int = 0
    line_end: int = 0
    column_start: int = 0
    column_end: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "target": self.target,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "column_start": self.column_start,
            "column_end": self.column_end,
            "extra": dict(self.extra),
            "metadata": dict(self.metadata),
        }


@dataclass
class SemgrepResult:
    """A raw Semgrep scan result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    findings: List[SemgrepFinding] = field(default_factory=list)
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "target": self.target,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class SemgrepScanResult:
    """Result of a Semgrep scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: SemgrepProfile = SemgrepProfile.QUICK
    status: SemgrepStatus = SemgrepStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[SemgrepResult] = field(default_factory=list)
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
# Semgrep installation detector
# ---------------------------------------------------------------------------

class SemgrepInstallationDetector:
    """Detect Semgrep installation on the system."""

    SEMGREP_BINARY_NAMES = ["semgrep", "semgrep.exe"]

    def __init__(self, config: Optional[SemgrepConfig] = None):
        self.config = config or SemgrepConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Semgrep. Returns (found, path, version)."""
        if self.config.semgrep_path and os.path.exists(self.config.semgrep_path):
            return True, self.config.semgrep_path, "unknown"

        for name in self.SEMGREP_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                return True, path, "unknown"

        common_paths = [
            os.path.join(os.path.expanduser("~"), ".local", "bin", "semgrep"),
            "/usr/local/bin/semgrep",
            "/usr/bin/semgrep",
            "C:\\\\tools\\\\semgrep\\\\semgrep.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                return True, p, "unknown"

        return False, "", ""


# ---------------------------------------------------------------------------
# Semgrep adapter
# ---------------------------------------------------------------------------

class SemgrepAdapter:
    """Adapter for Semgrep. Hides Semgrep-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[SemgrepConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or SemgrepConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = SemgrepStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = SemgrepInstallationDetector(self.config)

        found, path, version = self._detector.detect()
        if found:
            self._status = SemgrepStatus.INSTALLED
            self.config.semgrep_path = path
            self._version = version
        else:
            self._status = SemgrepStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> SemgrepStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (SemgrepStatus.NOT_INSTALLED, SemgrepStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "semgrep",
            "name": "Semgrep",
            "type": "external_engine",
            "category": "code_security",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "static_analysis",
                "rule_matching",
                "code_security_scan",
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
        return True, f"Semgrep {self.version}"

    # -- execution --

    def scan(self, targets: List[str], profile: SemgrepProfile = SemgrepProfile.QUICK,
             context: Optional[Dict[str, Any]] = None) -> SemgrepScanResult:
        """Run a Semgrep scan. Returns scan result."""
        context = context or {}
        result = SemgrepScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = SemgrepStatus.ERROR
            result.errors.append("Semgrep is not installed")
            return result

        result.status = SemgrepStatus.RUNNING

        try:
            output_file = None
            try:
                import tempfile
                output_file = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
                output_file.close()

                cmd = [self.config.semgrep_path, "scan"]
                cmd.extend(["--config", self.config.rules])
                cmd.extend(["--json"])
                cmd.extend(["--output", output_file.name])
                cmd.extend(targets)

                proc = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=self.config.timeout,
                )

                self._parse_output(output_file.name if output_file else "", result)

                if proc.returncode != 0 and proc.stderr:
                    result.errors.append(proc.stderr[:500])

                result.status = SemgrepStatus.STOPPED
                result.completed_at = time.monotonic()
            finally:
                if output_file and os.path.exists(output_file.name):
                    try:
                        os.remove(output_file.name)
                    except Exception:  # noqa: BLE001
                        pass
        except subprocess.TimeoutExpired:
            result.status = SemgrepStatus.ERROR
            result.errors.append(f"scan timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = SemgrepStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("semgrep scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("semgrep_scan_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "findings": len(result.results)})

        return result

    def _parse_output(self, output_file: str, result: SemgrepScanResult) -> None:
        """Parse Semgrep JSON output."""
        try:
            with open(output_file, "r") as f:
                data = json.load(f)
            for item in data.get("results", []):
                finding = SemgrepFinding(
                    target=item.get("path", ""),
                    rule_id=item.get("check_id", ""),
                    severity=item.get("extra", {}).get("severity", self.config.severity),
                    message=item.get("extra", {}).get("message", ""),
                    line_start=item.get("start", {}).get("line", 0),
                    line_end=item.get("end", {}).get("line", 0),
                    column_start=item.get("start", {}).get("col", 0),
                    column_end=item.get("end", {}).get("col", 0),
                    extra=item.get("extra", {}),
                )
                result.results.append(finding)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"JSON parse failed: {exc}")
            logger.error("Semgrep JSON parse failed: %s", exc)


# ---------------------------------------------------------------------------
# Semgrep normalizer
# ---------------------------------------------------------------------------

class SemgrepNormalizer:
    """Normalize Semgrep results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: SemgrepResult, scan_result: SemgrepScanResult) -> Dict[str, Any]:
        """Normalize a Semgrep result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "target": result.target,
            "finding_count": len(result.findings),
            "findings": [f.to_dict() for f in result.findings],
            "source_engine": "semgrep",
            "scan_id": scan_result.scan_id,
            "timestamp": result.timestamp,
        }

    def normalize_scan(self, scan_result: SemgrepScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Semgrep workflow integration
# ---------------------------------------------------------------------------

class SemgrepWorkflowIntegration:
    """Integrate Semgrep into the workflow engine."""

    def __init__(self, adapter: SemgrepAdapter, normalizer: Optional[SemgrepNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or SemgrepNormalizer()

    def create_semgrep_task(self, targets: List[str],
                            profile: SemgrepProfile = SemgrepProfile.QUICK,
                            parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Semgrep."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Semgrep {profile.value.title()} Scan",
            "task_type": "semgrep_scan",
            "engine_id": "semgrep",
            "action": f"semgrep_{profile.value}_scan",
            "parameters": params,
            "engine": "semgrep",
        }

    def execute_semgrep_task(self, targets: List[str],
                             profile: SemgrepProfile = SemgrepProfile.QUICK,
                             context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Semgrep scan task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.scan(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (SemgrepStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_semgrep_stage(self, targets: List[str],
                          profile: SemgrepProfile = SemgrepProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with Semgrep tasks."""
        return {
            "name": "Semgrep Scan",
            "description": "Semgrep source code security scanning",
            "tasks": [self.create_semgrep_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Semgrep execution worker
# ---------------------------------------------------------------------------

class SemgrepWorker:
    """Worker for executing Semgrep scans through the worker system."""

    def __init__(self, worker_id: str, adapter: SemgrepAdapter,
                 normalizer: Optional[SemgrepNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or SemgrepNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: SemgrepProfile = SemgrepProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> SemgrepScanResult:
        """Execute a Semgrep scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.scan(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Semgrep worker %s error: %s", self.worker_id, exc)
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

def create_semgrep_config(**kwargs) -> SemgrepConfig:
    return SemgrepConfig(**kwargs)


def create_semgrep_adapter(config: Optional[SemgrepConfig] = None, **kwargs) -> SemgrepAdapter:
    return SemgrepAdapter(config=config, **kwargs)


def create_semgrep_normalizer() -> SemgrepNormalizer:
    return SemgrepNormalizer()


def create_semgrep_workflow_integration(adapter: SemgrepAdapter) -> SemgrepWorkflowIntegration:
    return SemgrepWorkflowIntegration(adapter=adapter)


def create_semgrep_worker(worker_id: str, adapter: SemgrepAdapter) -> SemgrepWorker:
    return SemgrepWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "SemgrepProfile", "SemgrepStatus", "SemgrepConfig", "SemgrepFinding", "SemgrepResult", "SemgrepScanResult",
    "SemgrepInstallationDetector", "SemgrepAdapter",
    "SemgrepNormalizer", "SemgrepWorkflowIntegration", "SemgrepWorker",
    "create_semgrep_config", "create_semgrep_adapter", "create_semgrep_normalizer",
    "create_semgrep_workflow_integration", "create_semgrep_worker",
]
