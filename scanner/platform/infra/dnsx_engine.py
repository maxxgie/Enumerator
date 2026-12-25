"""dnsx External Engine Integration.

Integrates dnsx into Enumerator as an external DNS resolution and intelligence
engine adapter. dnsx remains responsible for DNS queries, record extraction,
and resolution checks. Enumerator handles execution orchestration, result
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

logger = logging.getLogger("enumerator.infra.dnsx")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class DnsxProfile(str, Enum):
    FAST = "fast"
    FULL = "full"
    CUSTOM = "custom"


class DnsxStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# dnsx configuration
# ---------------------------------------------------------------------------

@dataclass
class DnsxConfig:
    """dnsx engine configuration."""

    dnsx_path: str = ""
    timeout: int = 30
    # query types
    a_record: bool = True
    aaaa_record: bool = True
    cname_record: bool = True
    mx_record: bool = True
    ns_record: bool = True
    txt_record: bool = True
    ptr_record: bool = False
    # wildcard detection
    wildcard: bool = True
    # concurrency
    concurrency: int = 100
    rate_limit: int = 100
    retries: int = 2
    # output
    json_output: bool = True

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "dnsx_path": self.dnsx_path,
            "timeout": self.timeout,
            "a_record": self.a_record,
            "aaaa_record": self.aaaa_record,
            "cname_record": self.cname_record,
            "mx_record": self.mx_record,
            "ns_record": self.ns_record,
            "txt_record": self.txt_record,
            "ptr_record": self.ptr_record,
            "wildcard": self.wildcard,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "retries": self.retries,
            "json_output": self.json_output,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 1:
            return False, "timeout must be >= 1 second"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.retries < 0:
            return False, "retries must be >= 0"
        return True, ""


# ---------------------------------------------------------------------------
# dnsx result models
# ---------------------------------------------------------------------------

@dataclass
class DnsxResult:
    """A raw dnsx resolution result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    host: str = ""
    a: List[str] = field(default_factory=list)
    aaaa: List[str] = field(default_factory=list)
    cname: List[str] = field(default_factory=list)
    mx: List[str] = field(default_factory=list)
    ns: List[str] = field(default_factory=list)
    txt: List[str] = field(default_factory=list)
    ptr: List[str] = field(default_factory=list)
    wildcard: bool = False
    timestamp: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "host": self.host,
            "a": list(self.a),
            "aaaa": list(self.aaaa),
            "cname": list(self.cname),
            "mx": list(self.mx),
            "ns": list(self.ns),
            "txt": list(self.txt),
            "ptr": list(self.ptr),
            "wildcard": self.wildcard,
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class DnsxScanResult:
    """Result of a dnsx scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: DnsxProfile = DnsxProfile.FAST
    status: DnsxStatus = DnsxStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[DnsxResult] = field(default_factory=list)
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
# dnsx installation detector
# ---------------------------------------------------------------------------

class DnsxInstallationDetector:
    """Detect dnsx installation on the system."""

    DNSX_BINARY_NAMES = ["dnsx", "dnsx.exe"]

    def __init__(self, config: Optional[DnsxConfig] = None):
        self.config = config or DnsxConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect dnsx. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.dnsx_path and os.path.exists(self.config.dnsx_path):
            version = self._get_version(self.config.dnsx_path)
            return True, self.config.dnsx_path, version

        # 2. Check PATH
        for name in self.DNSX_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "dnsx"),
            "/usr/local/bin/dnsx",
            "/usr/bin/dnsx",
            "C:\\tools\\dnsx\\dnsx.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get dnsx version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "dnsx" in line.lower():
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
# dnsx adapter
# ---------------------------------------------------------------------------

class DnsxAdapter:
    """Adapter for dnsx. Hides dnsx-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[DnsxConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or DnsxConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = DnsxStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = DnsxInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = DnsxStatus.INSTALLED
            self.config.dnsx_path = path
            self._version = version
        else:
            self._status = DnsxStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> DnsxStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (DnsxStatus.NOT_INSTALLED, DnsxStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "dnsx",
            "name": "ProjectDiscovery dnsx",
            "type": "external_engine",
            "category": "dns_resolution",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "dns_resolution", "record_extraction", "wildcard_detection",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def resolve(self, targets: List[str], profile: DnsxProfile = DnsxProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> DnsxScanResult:
        """Resolve DNS for targets. Returns scan result."""
        context = context or {}
        result = DnsxScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = DnsxStatus.ERROR
            result.errors.append("dnsx is not installed")
            return result

        result.status = DnsxStatus.RUNNING

        try:
            cmd = [self.config.dnsx_path]

            # targets
            if len(targets) == 1:
                cmd.extend(["-d", targets[0]])
            else:
                import tempfile
                tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
                for t in targets:
                    tf.write(t + "\n")
                tf.close()
                cmd.extend(["-l", tf.name])

            # query types
            if self.config.a_record:
                cmd.append("-a")
            if self.config.aaaa_record:
                cmd.append("-aaaa")
            if self.config.cname_record:
                cmd.append("-cname")
            if self.config.mx_record:
                cmd.append("-mx")
            if self.config.ns_record:
                cmd.append("-ns")
            if self.config.txt_record:
                cmd.append("-txt")
            if self.config.ptr_record:
                cmd.append("-ptr")

            # wildcard detection
            if self.config.wildcard:
                cmd.append("-wd")

            # concurrency
            cmd.extend(["-c", str(self.config.concurrency)])

            # rate limit
            cmd.extend(["-rl", str(self.config.rate_limit)])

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
                timeout=self.config.timeout * 2 + 30,
            )

            # parse output
            self._parse_output(proc.stdout, result)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = DnsxStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = DnsxStatus.ERROR
            result.errors.append(f"resolution timed out after {self.config.timeout * 2}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = DnsxStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("dnsx resolution failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("dnsx_resolve_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "resolved": len(result.results)})

        return result

    def _parse_output(self, output: str, result: DnsxScanResult) -> None:
        """Parse dnsx JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                dr = DnsxResult(
                    host=data.get("host", ""),
                    a=data.get("a", []) or [],
                    aaaa=data.get("aaaa", []) or [],
                    cname=data.get("cname", []) or [],
                    mx=data.get("mx", []) or [],
                    ns=data.get("ns", []) or [],
                    txt=data.get("txt", []) or [],
                    ptr=data.get("ptr", []) or [],
                    wildcard=data.get("wildcard", False),
                    timestamp=data.get("timestamp", ""),
                )
                if dr.host:
                    result.results.append(dr)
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
            return True, f"dnsx {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# dnsx normalizer
# ---------------------------------------------------------------------------

class DnsxNormalizer:
    """Normalize dnsx results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: DnsxResult, scan_result: DnsxScanResult) -> Dict[str, Any]:
        """Normalize a dnsx result into asset intelligence dict."""
        self._normalization_count += 1
        ips = result.a + result.aaaa
        return {
            "host": result.host,
            "a_records": list(result.a),
            "aaaa_records": list(result.aaaa),
            "cname_records": list(result.cname),
            "mx_records": list(result.mx),
            "ns_records": list(result.ns),
            "txt_records": list(result.txt),
            "ptr_records": list(result.ptr),
            "wildcard": result.wildcard,
            "ips": ips,
            "source_engine": "dnsx",
            "scan_id": scan_result.scan_id,
            "timestamp": result.timestamp,
        }

    def normalize_scan(self, scan_result: DnsxScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# dnsx workflow integration
# ---------------------------------------------------------------------------

class DnsxWorkflowIntegration:
    """Integrate dnsx into the workflow engine."""

    def __init__(self, adapter: DnsxAdapter, normalizer: Optional[DnsxNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or DnsxNormalizer()

    def create_dnsx_task(self, targets: List[str],
                         profile: DnsxProfile = DnsxProfile.FAST,
                         parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for dnsx."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"dnsx {profile.value.title()} Resolution",
            "task_type": "dnsx_resolve",
            "engine_id": "dnsx",
            "action": f"dnsx_{profile.value}_resolve",
            "parameters": params,
            "engine": "dnsx",
        }

    def execute_dnsx_task(self, targets: List[str],
                          profile: DnsxProfile = DnsxProfile.FAST,
                          context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a dnsx resolution task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.resolve(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (DnsxStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "resolved_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_dnsx_stage(self, targets: List[str],
                       profile: DnsxProfile = DnsxProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with dnsx tasks."""
        return {
            "name": "dnsx Resolution",
            "description": "dnsx DNS resolution and intelligence",
            "tasks": [self.create_dnsx_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# dnsx execution worker
# ---------------------------------------------------------------------------

class DnsxWorker:
    """Worker for executing dnsx resolution through the worker system."""

    def __init__(self, worker_id: str, adapter: DnsxAdapter,
                 normalizer: Optional[DnsxNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or DnsxNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: DnsxProfile = DnsxProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> DnsxScanResult:
        """Execute a dnsx resolution."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.resolve(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("dnsx worker %s error: %s", self.worker_id, exc)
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

def create_dnsx_config(**kwargs) -> DnsxConfig:
    return DnsxConfig(**kwargs)


def create_dnsx_adapter(config: Optional[DnsxConfig] = None, **kwargs) -> DnsxAdapter:
    return DnsxAdapter(config=config, **kwargs)


def create_dnsx_normalizer() -> DnsxNormalizer:
    return DnsxNormalizer()


def create_dnsx_workflow_integration(adapter: DnsxAdapter) -> DnsxWorkflowIntegration:
    return DnsxWorkflowIntegration(adapter=adapter)


def create_dnsx_worker(worker_id: str, adapter: DnsxAdapter) -> DnsxWorker:
    return DnsxWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "DnsxProfile", "DnsxStatus", "DnsxConfig", "DnsxResult", "DnsxScanResult",
    "DnsxInstallationDetector", "DnsxAdapter",
    "DnsxNormalizer", "DnsxWorkflowIntegration", "DnsxWorker",
    "create_dnsx_config", "create_dnsx_adapter", "create_dnsx_normalizer",
    "create_dnsx_workflow_integration", "create_dnsx_worker",
]
