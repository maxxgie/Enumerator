"""httpx External Engine Integration.

Integrates httpx (ProjectDiscovery) into Enumerator as an external HTTP
probing and web service intelligence engine adapter. httpx remains responsible
for HTTP probing, status codes, titles, headers, technologies, and TLS information.
Enumerator handles execution orchestration, result normalization, asset enrichment,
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
from urllib.parse import urlparse

logger = logging.getLogger("enumerator.infra.httpx")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class HttpxProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    HEADERS = "headers"
    TECHNOLOGY = "technology"
    CUSTOM = "custom"


class HttpxStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Httpx configuration
# ---------------------------------------------------------------------------

@dataclass
class HttpxConfig:
    """Httpx engine configuration."""

    httpx_path: str = ""
    timeout: int = 30
    follow_redirects: bool = True
    status_codes: bool = True
    title: bool = True
    tech_detect: bool = True
    tls_info: bool = True
    ssl_minimum_version: bool = False
    http2: bool = False
    concurrency: int = 50
    rate_limit: int = 100
    bulk_size: int = 100
    retries: int = 2
    # output
    json_output: bool = True
    # scope
    in_scope_only: bool = True

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "httpx_path": self.httpx_path,
            "timeout": self.timeout,
            "follow_redirects": self.follow_redirects,
            "status_codes": self.status_codes,
            "title": self.title,
            "tech_detect": self.tech_detect,
            "tls_info": self.tls_info,
            "ssl_minimum_version": self.ssl_minimum_version,
            "http2": self.http2,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "bulk_size": self.bulk_size,
            "retries": self.retries,
            "json_output": self.json_output,
            "in_scope_only": self.in_scope_only,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 1:
            return False, "timeout must be >= 1 second"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.rate_limit < 1:
            return False, "rate_limit must be >= 1"
        if self.retries < 0:
            return False, "retries must be >= 0"
        return True, ""


# ---------------------------------------------------------------------------
# Httpx result models
# ---------------------------------------------------------------------------

@dataclass
class HttpxResult:
    """A raw httpx probing result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url: str = ""
    status_code: int = 0
    title: str = ""
    technologies: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    tls_info: Dict[str, Any] = field(default_factory=dict)
    ip: str = ""
    timestamp: str = ""
    body_size: int = 0
    redirect_chain: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "url": self.url,
            "status_code": self.status_code,
            "title": self.title,
            "technologies": list(self.technologies),
            "headers": dict(self.headers),
            "tls_info": dict(self.tls_info),
            "ip": self.ip,
            "timestamp": self.timestamp,
            "body_size": self.body_size,
            "redirect_chain": list(self.redirect_chain),
            "metadata": dict(self.metadata),
        }


@dataclass
class HttpxScanResult:
    """Result of an httpx probe execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: HttpxProfile = HttpxProfile.QUICK
    status: HttpxStatus = HttpxStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[HttpxResult] = field(default_factory=list)
    targets_probed: int = 0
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
            "targets_probed": self.targets_probed,
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    def severity_distribution(self) -> Dict[str, int]:
        # httpx doesn't have severity; return count by status code range
        counts = {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "total": 0}
        for r in self.results:
            counts["total"] += 1
            rng = str(r.status_code // 100) + "xx"
            if rng in counts:
                counts[rng] += 1
        return counts


# ---------------------------------------------------------------------------
# Httpx installation detector
# ---------------------------------------------------------------------------

class HttpxInstallationDetector:
    """Detect httpx installation on the system."""

    HTPX_BINARY_NAMES = ["httpx", "httpx.exe"]

    def __init__(self, config: Optional[HttpxConfig] = None):
        self.config = config or HttpxConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect httpx. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.httpx_path and os.path.exists(self.config.httpx_path):
            version = self._get_version(self.config.httpx_path)
            return True, self.config.httpx_path, version

        # 2. Check PATH
        for name in self.HTPX_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "httpx"),
            "/usr/local/bin/httpx",
            "/usr/bin/httpx",
            "C:\\tools\\httpx\\httpx.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get httpx version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "httpx" in line.lower():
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
# Httpx adapter
# ---------------------------------------------------------------------------

class HttpxAdapter:
    """Adapter for httpx. Hides httpx-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[HttpxConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or HttpxConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = HttpxStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = HttpxInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = HttpxStatus.INSTALLED
            self.config.httpx_path = path
            self._version = version
        else:
            self._status = HttpxStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> HttpxStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (HttpxStatus.NOT_INSTALLED, HttpxStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "httpx",
            "name": "ProjectDiscovery httpx",
            "type": "external_engine",
            "category": "http_probing",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "http_probing", "status_codes", "titles", "headers",
                "technology_detection", "tls_info", "http2",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def probe_targets(self, targets: List[str], profile: HttpxProfile = HttpxProfile.QUICK,
                      context: Optional[Dict[str, Any]] = None) -> HttpxScanResult:
        """Probe targets with httpx. Returns scan result."""
        context = context or {}
        result = HttpxScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = HttpxStatus.ERROR
            result.errors.append("httpx is not installed")
            return result

        result.status = HttpxStatus.RUNNING

        try:
            cmd = [self.config.httpx_path]

            # targets
            if len(targets) == 1:
                cmd.extend(["-u", targets[0]])
            else:
                import tempfile
                tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
                for t in targets:
                    tf.write(t + "\n")
                tf.close()
                cmd.extend(["-l", tf.name])

            # profile-based flags
            if profile == HttpxProfile.QUICK:
                cmd.extend(["-status-code", "-title", "-tech-detect"])
            elif profile == HttpxProfile.FULL:
                cmd.extend(["-status-code", "-title", "-tech-detect", "-tls-info",
                           "-follow-redirects", "-ssl-minimum-version"])
            elif profile == HttpxProfile.HEADERS:
                cmd.extend(["-status-code", "-title", "-hdrs"])
            elif profile == HttpxProfile.TECHNOLOGY:
                cmd.extend(["-status-code", "-title", "-tech-detect"])

            # timeout
            cmd.extend(["-timeout", str(self.config.timeout)])

            # follow redirects
            if self.config.follow_redirects:
                cmd.append("-follow-redirects")

            # concurrency
            cmd.extend(["-c", str(self.config.concurrency)])

            # rate limit
            cmd.extend(["-rl", str(self.config.rate_limit)])

            # bulk size
            cmd.extend(["-bs", str(self.config.bulk_size)])

            # retries
            cmd.extend(["-retries", str(self.config.retries)])

            # json output
            if self.config.json_output:
                cmd.append("-json")

            # execute
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout * 2 + 30,
            )

            # parse output
            self._parse_output(proc.stdout, result)
            result.targets_probed = len(targets)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = HttpxStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = HttpxStatus.ERROR
            result.errors.append(f"probe timed out after {self.config.timeout * 2}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = HttpxStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("httpx probe failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("httpx_probe_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "probed": result.targets_probed})

        return result

    def _parse_output(self, output: str, result: HttpxScanResult) -> None:
        """Parse httpx JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                hr = self._parse_json_result(data)
                if hr:
                    result.results.append(hr)
            except json.JSONDecodeError:
                continue

    def _parse_json_result(self, data: Dict[str, Any]) -> Optional[HttpxResult]:
        """Parse a single JSON result from httpx."""
        try:
            hr = HttpxResult()
            hr.url = data.get("url", data.get("target", ""))
            hr.status_code = int(data.get("status_code", "0") or "0")
            hr.title = data.get("title", "")
            hr.technologies = data.get("tech", []) or data.get("technologies", [])
            hr.headers = data.get("headers", {}) or {}
            hr.tls_info = data.get("tls", {}) or data.get("tls_info", {})
            hr.ip = data.get("ip", "")
            hr.timestamp = data.get("timestamp", "")
            hr.body_size = int(data.get("body_size", "0") or "0")
            hr.redirect_chain = data.get("redirect_chain", []) or []
            return hr
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to parse httpx result: %s", exc)
            return None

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
            return True, f"httpx {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Httpx finding normalizer
# ---------------------------------------------------------------------------

class HttpxFindingNormalizer:
    """Normalize httpx results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: HttpxResult, scan_result: HttpxScanResult) -> Dict[str, Any]:
        """Normalize an httpx result into asset intelligence dict."""
        self._normalization_count += 1

        # extract technologies
        techs = result.technologies or []

        # build intelligence
        return {
            "url": result.url,
            "status_code": result.status_code,
            "title": result.title,
            "technologies": list(techs),
            "headers": dict(result.headers),
            "tls_info": dict(result.tls_info),
            "ip": result.ip,
            "source_engine": "httpx",
            "scan_id": scan_result.scan_id,
            "timestamp": result.timestamp,
            "body_size": result.body_size,
        }

    def normalize_scan(self, scan_result: HttpxScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        normalized = []
        for r in scan_result.results:
            normalized.append(self.normalize_result(r, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Httpx workflow integration
# ---------------------------------------------------------------------------

class HttpxWorkflowIntegration:
    """Integrate httpx into the workflow engine."""

    def __init__(self, adapter: HttpxAdapter, normalizer: Optional[HttpxFindingNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or HttpxFindingNormalizer()

    def create_httpx_task(self, targets: List[str],
                          profile: HttpxProfile = HttpxProfile.QUICK,
                          parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for httpx."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"httpx {profile.value.title()} Probe",
            "task_type": "httpx_probe",
            "engine_id": "httpx",
            "action": f"httpx_{profile.value}_probe",
            "parameters": params,
            "engine": "httpx",
        }

    def execute_httpx_task(self, targets: List[str],
                           profile: HttpxProfile = HttpxProfile.QUICK,
                           context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute an httpx probe task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.probe_targets(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (HttpxStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "probed_count": scan_result.targets_probed,
            "result_count": len(scan_result.results),
            "normalized": normalized,
            "errors": scan_result.errors,
            "severity_distribution": scan_result.severity_distribution(),
        }

    def get_httpx_stage(self, targets: List[str],
                        profile: HttpxProfile = HttpxProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with httpx tasks."""
        return {
            "name": "Httpx Probe",
            "description": "httpx HTTP probing and web service intelligence",
            "tasks": [self.create_httpx_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Httpx execution worker
# ---------------------------------------------------------------------------

class HttpxWorker:
    """Worker for executing httpx probes through the worker system."""

    def __init__(self, worker_id: str, adapter: HttpxAdapter,
                 normalizer: Optional[HttpxFindingNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or HttpxFindingNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str],
                profile: HttpxProfile = HttpxProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> HttpxScanResult:
        """Execute an httpx probe."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.probe_targets(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("httpx worker %s error: %s", self.worker_id, exc)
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

def create_httpx_config(**kwargs) -> HttpxConfig:
    return HttpxConfig(**kwargs)


def create_httpx_adapter(config: Optional[HttpxConfig] = None, **kwargs) -> HttpxAdapter:
    return HttpxAdapter(config=config, **kwargs)


def create_httpx_normalizer() -> HttpxFindingNormalizer:
    return HttpxFindingNormalizer()


def create_httpx_workflow_integration(adapter: HttpxAdapter) -> HttpxWorkflowIntegration:
    return HttpxWorkflowIntegration(adapter=adapter)


def create_httpx_worker(worker_id: str, adapter: HttpxAdapter) -> HttpxWorker:
    return HttpxWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "HttpxProfile", "HttpxStatus", "HttpxConfig", "HttpxResult", "HttpxScanResult",
    "HttpxInstallationDetector", "HttpxAdapter",
    "HttpxFindingNormalizer", "HttpxWorkflowIntegration", "HttpxWorker",
    "create_httpx_config", "create_httpx_adapter", "create_httpx_normalizer",
    "create_httpx_workflow_integration", "create_httpx_worker",
]
