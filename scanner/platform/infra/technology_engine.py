"""Technology Intelligence External Engine Integration.

Integrates technology detection tools (WhatWeb, Wappalyzer-compatible sources)
into Enumerator as an external technology intelligence engine adapter. External
tools remain responsible for technology fingerprinting. Enumerator handles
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

logger = logging.getLogger("enumerator.infra.technology")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class TechnologyProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    CUSTOM = "custom"


class TechnologyStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Technology configuration
# ---------------------------------------------------------------------------

@dataclass
class TechnologyConfig:
    """Technology intelligence engine configuration."""

    whatweb_path: str = ""
    timeout: int = 60
    aggression: int = 1  # 1-4
    # output
    json_output: bool = True
    # concurrency
    concurrency: int = 10

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "whatweb_path": self.whatweb_path,
            "timeout": self.timeout,
            "aggression": self.aggression,
            "json_output": self.json_output,
            "concurrency": self.concurrency,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 5:
            return False, "timeout must be >= 5 seconds"
        if self.aggression < 1 or self.aggression > 4:
            return False, "aggression must be 1-4"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        return True, ""


# ---------------------------------------------------------------------------
# Technology result models
# ---------------------------------------------------------------------------

@dataclass
class TechnologyDetection:
    """A detected technology."""

    detection_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    version: str = ""
    category: str = ""
    confidence: float = 0.0
    source: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "detection_id": self.detection_id,
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "confidence": self.confidence,
            "source": self.source,
            "metadata": dict(self.metadata),
        }


@dataclass
class TechnologyResult:
    """A raw technology detection result for a target."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    technologies: List[TechnologyDetection] = field(default_factory=list)
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "target": self.target,
            "technologies": [t.to_dict() for t in self.technologies],
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class TechnologyScanResult:
    """Result of a technology detection execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: TechnologyProfile = TechnologyProfile.QUICK
    status: TechnologyStatus = TechnologyStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[TechnologyResult] = field(default_factory=list)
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
# Technology installation detector
# ---------------------------------------------------------------------------

class TechnologyInstallationDetector:
    """Detect technology detection tools on the system."""

    WHATWEB_BINARY_NAMES = ["whatweb", "whatweb.exe"]

    def __init__(self, config: Optional[TechnologyConfig] = None):
        self.config = config or TechnologyConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect WhatWeb. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.whatweb_path and os.path.exists(self.config.whatweb_path):
            version = self._get_version(self.config.whatweb_path)
            return True, self.config.whatweb_path, version

        # 2. Check PATH
        for name in self.WHATWEB_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            "/usr/bin/whatweb",
            "/usr/local/bin/whatweb",
            "C:\\tools\\whatweb\\whatweb.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get WhatWeb version."""
        try:
            result = subprocess.run(
                [path, "--version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "whatweb" in line.lower():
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
# Technology adapter
# ---------------------------------------------------------------------------

class TechnologyAdapter:
    """Adapter for technology detection tools. Hides tool-specific details."""

    def __init__(self, config: Optional[TechnologyConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or TechnologyConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = TechnologyStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = TechnologyInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = TechnologyStatus.INSTALLED
            self.config.whatweb_path = path
            self._version = version
        else:
            self._status = TechnologyStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> TechnologyStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (TechnologyStatus.NOT_INSTALLED, TechnologyStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "technology",
            "name": "Technology Intelligence",
            "type": "external_engine",
            "category": "technology_detection",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "technology_fingerprinting", "version_detection",
                "category_classification",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def detect_technologies(self, targets: List[str], profile: TechnologyProfile = TechnologyProfile.QUICK,
                            context: Optional[Dict[str, Any]] = None) -> TechnologyScanResult:
        """Detect technologies for targets. Returns scan result."""
        context = context or {}
        result = TechnologyScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = TechnologyStatus.ERROR
            result.errors.append("Technology detection tool is not installed")
            return result

        result.status = TechnologyStatus.RUNNING

        try:
            for target in targets:
                tr = TechnologyResult(target=target)

                cmd = [self.config.whatweb_path]
                cmd.extend(["--color=never"])

                if self.config.json_output:
                    cmd.append("--log-json=-")

                cmd.extend(["-a", str(self.config.aggression)])
                cmd.append(target)

                proc = subprocess.run(
                    cmd, capture_output=True, text=True,
                    timeout=self.config.timeout,
                )

                self._parse_output(proc.stdout, tr)

                if proc.returncode != 0 and proc.stderr:
                    result.errors.append(proc.stderr[:500])

                result.results.append(tr)

            result.status = TechnologyStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = TechnologyStatus.ERROR
            result.errors.append(f"detection timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = TechnologyStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("technology detection failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("technology_detect_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "targets": len(targets)})

        return result

    def _parse_output(self, output: str, tr: TechnologyResult) -> None:
        """Parse WhatWeb JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                plugins = data.get("plugins", {})
                for plugin_name, plugin_data in plugins.items():
                    td = TechnologyDetection(
                        name=plugin_name,
                        version=plugin_data.get("version", [""])[0] if isinstance(plugin_data.get("version"), list) else str(plugin_data.get("version", "")),
                        category=plugin_data.get("category", [""])[0] if isinstance(plugin_data.get("category"), list) else str(plugin_data.get("category", "")),
                        confidence=0.9,
                        source="whatweb",
                    )
                    tr.technologies.append(td)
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
            return True, f"Technology Intelligence {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Technology normalizer
# ---------------------------------------------------------------------------

class TechnologyNormalizer:
    """Normalize technology detection results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: TechnologyResult, scan_result: TechnologyScanResult) -> Dict[str, Any]:
        """Normalize a technology result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "target": result.target,
            "technologies": [t.to_dict() for t in result.technologies],
            "technology_count": len(result.technologies),
            "source_engine": "technology",
            "scan_id": scan_result.scan_id,
            "timestamp": result.timestamp,
        }

    def normalize_scan(self, scan_result: TechnologyScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Technology workflow integration
# ---------------------------------------------------------------------------

class TechnologyWorkflowIntegration:
    """Integrate technology detection into the workflow engine."""

    def __init__(self, adapter: TechnologyAdapter, normalizer: Optional[TechnologyNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or TechnologyNormalizer()

    def create_technology_task(self, targets: List[str],
                               profile: TechnologyProfile = TechnologyProfile.QUICK,
                               parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for technology detection."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Technology {profile.value.title()} Detection",
            "task_type": "technology_detect",
            "engine_id": "technology",
            "action": f"technology_{profile.value}_detect",
            "parameters": params,
            "engine": "technology",
        }

    def execute_technology_task(self, targets: List[str],
                                profile: TechnologyProfile = TechnologyProfile.QUICK,
                                context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a technology detection task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.detect_technologies(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (TechnologyStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_technology_stage(self, targets: List[str],
                             profile: TechnologyProfile = TechnologyProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with technology detection tasks."""
        return {
            "name": "Technology Detection",
            "description": "Technology fingerprinting and identification",
            "tasks": [self.create_technology_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Technology execution worker
# ---------------------------------------------------------------------------

class TechnologyWorker:
    """Worker for executing technology detection through the worker system."""

    def __init__(self, worker_id: str, adapter: TechnologyAdapter,
                 normalizer: Optional[TechnologyNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or TechnologyNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: TechnologyProfile = TechnologyProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> TechnologyScanResult:
        """Execute technology detection."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.detect_technologies(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Technology worker %s error: %s", self.worker_id, exc)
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

def create_technology_config(**kwargs) -> TechnologyConfig:
    return TechnologyConfig(**kwargs)


def create_technology_adapter(config: Optional[TechnologyConfig] = None, **kwargs) -> TechnologyAdapter:
    return TechnologyAdapter(config=config, **kwargs)


def create_technology_normalizer() -> TechnologyNormalizer:
    return TechnologyNormalizer()


def create_technology_workflow_integration(adapter: TechnologyAdapter) -> TechnologyWorkflowIntegration:
    return TechnologyWorkflowIntegration(adapter=adapter)


def create_technology_worker(worker_id: str, adapter: TechnologyAdapter) -> TechnologyWorker:
    return TechnologyWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "TechnologyProfile", "TechnologyStatus", "TechnologyConfig",
    "TechnologyDetection", "TechnologyResult", "TechnologyScanResult",
    "TechnologyInstallationDetector", "TechnologyAdapter",
    "TechnologyNormalizer", "TechnologyWorkflowIntegration", "TechnologyWorker",
    "create_technology_config", "create_technology_adapter", "create_technology_normalizer",
    "create_technology_workflow_integration", "create_technology_worker",
]
