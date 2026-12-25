"""Amass External Engine Integration.

Integrates Amass into Enumerator as an external advanced attack surface mapping
engine adapter. Amass remains responsible for asset discovery, relationships,
and DNS intelligence. Enumerator handles execution orchestration, result
normalization, and workflow integration.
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

logger = logging.getLogger("enumerator.infra.amass")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class AmassProfile(str, Enum):
    FAST = "fast"
    FULL = "full"
    CUSTOM = "custom"


class AmassStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Amass configuration
# ---------------------------------------------------------------------------

@dataclass
class AmassConfig:
    """Amass engine configuration."""

    amass_path: str = ""
    timeout: int = 300
    # scan types
    passive: bool = True
    active: bool = False
    brute: bool = False
    # output
    json_output: bool = True
    # concurrency
    max_dns_queries: int = 1000

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "amass_path": self.amass_path,
            "timeout": self.timeout,
            "passive": self.passive,
            "active": self.active,
            "brute": self.brute,
            "json_output": self.json_output,
            "max_dns_queries": self.max_dns_queries,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.max_dns_queries < 1:
            return False, "max_dns_queries must be >= 1"
        return True, ""


# ---------------------------------------------------------------------------
# Amass result models
# ---------------------------------------------------------------------------

@dataclass
class AmassResult:
    """A raw Amass discovery result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    domain: str = ""
    addresses: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    tag: str = ""
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "name": self.name,
            "domain": self.domain,
            "addresses": list(self.addresses),
            "sources": list(self.sources),
            "tag": self.tag,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class AmassScanResult:
    """Result of an Amass scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    profile: AmassProfile = AmassProfile.FAST
    status: AmassStatus = AmassStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[AmassResult] = field(default_factory=list)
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
# Amass installation detector
# ---------------------------------------------------------------------------

class AmassInstallationDetector:
    """Detect Amass installation on the system."""

    AMASS_BINARY_NAMES = ["amass", "amass.exe"]

    def __init__(self, config: Optional[AmassConfig] = None):
        self.config = config or AmassConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Amass. Returns (found, path, version)."""
        if self.config.amass_path and os.path.exists(self.config.amass_path):
            return True, self.config.amass_path, "unknown"

        for name in self.AMASS_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                return True, path, "unknown"

        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "amass"),
            "/usr/local/bin/amass",
            "/usr/bin/amass",
            "C:\\tools\\amass\\amass.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                return True, p, "unknown"

        return False, "", ""


# ---------------------------------------------------------------------------
# Amass adapter
# ---------------------------------------------------------------------------

class AmassAdapter:
    """Adapter for Amass. Hides Amass-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[AmassConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or AmassConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = AmassStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = AmassInstallationDetector(self.config)

        found, path, version = self._detector.detect()
        if found:
            self._status = AmassStatus.INSTALLED
            self.config.amass_path = path
            self._version = version
        else:
            self._status = AmassStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> AmassStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (AmassStatus.NOT_INSTALLED, AmassStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "amass",
            "name": "OWASP Amass",
            "type": "external_engine",
            "category": "attack_surface_mapping",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "asset_discovery", "relationship_mapping",
                "dns_intelligence", "passive_enumeration",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def enumerate(self, target: str, profile: AmassProfile = AmassProfile.FAST,
                  context: Optional[Dict[str, Any]] = None) -> AmassScanResult:
        """Enumerate attack surface for a target. Returns scan result."""
        context = context or {}
        result = AmassScanResult(target=target, profile=profile)

        if not self.is_installed:
            result.status = AmassStatus.ERROR
            result.errors.append("Amass is not installed")
            return result

        result.status = AmassStatus.RUNNING

        try:
            cmd = [self.config.amass_path, "enum", "-d", target]

            if self.config.passive:
                cmd.append("-passive")
            if self.config.active:
                cmd.append("-active")
            if self.config.brute:
                cmd.append("-brute")

            if self.config.json_output:
                cmd.append("-json")

            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout,
            )

            self._parse_output(proc.stdout, result)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = AmassStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = AmassStatus.ERROR
            result.errors.append(f"enumeration timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = AmassStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("Amass enumeration failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("amass_enum_completed", resource=target,
                                  details={"profile": profile.value, "results": len(result.results)})

        return result

    def _parse_output(self, output: str, result: AmassScanResult) -> None:
        """Parse Amass JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                ar = AmassResult(
                    name=data.get("name", ""),
                    domain=data.get("domain", result.target),
                    addresses=data.get("addresses", []),
                    sources=data.get("sources", []),
                    tag=data.get("tag", ""),
                    timestamp=data.get("timestamp", ""),
                )
                if ar.name:
                    result.results.append(ar)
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
        return True, f"Amass {self.version}"


# ---------------------------------------------------------------------------
# Amass normalizer
# ---------------------------------------------------------------------------

class AmassNormalizer:
    """Normalize Amass results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: AmassResult, scan_result: AmassScanResult) -> Dict[str, Any]:
        """Normalize an Amass result into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "name": result.name,
            "domain": result.domain,
            "addresses": list(result.addresses),
            "sources": list(result.sources),
            "tag": result.tag,
            "timestamp": result.timestamp,
            "source_engine": "amass",
            "scan_id": scan_result.scan_id,
        }

    def normalize_scan(self, scan_result: AmassScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        seen = set()
        for r in scan_result.results:
            if r.name in seen:
                continue
            seen.add(r.name)
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Amass workflow integration
# ---------------------------------------------------------------------------

class AmassWorkflowIntegration:
    """Integrate Amass into the workflow engine."""

    def __init__(self, adapter: AmassAdapter, normalizer: Optional[AmassNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or AmassNormalizer()

    def create_amass_task(self, target: str,
                          profile: AmassProfile = AmassProfile.FAST,
                          parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Amass."""
        params = parameters or {}
        params["target"] = target
        params["profile"] = profile.value
        return {
            "name": f"Amass {profile.value.title()} Enumeration",
            "task_type": "amass_enum",
            "engine_id": "amass",
            "action": f"amass_{profile.value}_enum",
            "parameters": params,
            "engine": "amass",
        }

    def execute_amass_task(self, target: str,
                           profile: AmassProfile = AmassProfile.FAST,
                           context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute an Amass enumeration task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.enumerate(target, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (AmassStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "target": target,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_amass_stage(self, target: str,
                        profile: AmassProfile = AmassProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with Amass tasks."""
        return {
            "name": "Amass Enumeration",
            "description": "Amass advanced attack surface mapping",
            "tasks": [self.create_amass_task(target, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Amass execution worker
# ---------------------------------------------------------------------------

class AmassWorker:
    """Worker for executing Amass enumeration through the worker system."""

    def __init__(self, worker_id: str, adapter: AmassAdapter,
                 normalizer: Optional[AmassNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or AmassNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, target: str, profile: AmassProfile = AmassProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> AmassScanResult:
        """Execute an Amass enumeration."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.enumerate(target, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Amass worker %s error: %s", self.worker_id, exc)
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

def create_amass_config(**kwargs) -> AmassConfig:
    return AmassConfig(**kwargs)


def create_amass_adapter(config: Optional[AmassConfig] = None, **kwargs) -> AmassAdapter:
    return AmassAdapter(config=config, **kwargs)


def create_amass_normalizer() -> AmassNormalizer:
    return AmassNormalizer()


def create_amass_workflow_integration(adapter: AmassAdapter) -> AmassWorkflowIntegration:
    return AmassWorkflowIntegration(adapter=adapter)


def create_amass_worker(worker_id: str, adapter: AmassAdapter) -> AmassWorker:
    return AmassWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "AmassProfile", "AmassStatus", "AmassConfig", "AmassResult", "AmassScanResult",
    "AmassInstallationDetector", "AmassAdapter",
    "AmassNormalizer", "AmassWorkflowIntegration", "AmassWorker",
    "create_amass_config", "create_amass_adapter", "create_amass_normalizer",
    "create_amass_workflow_integration", "create_amass_worker",
]
