"""Nmap External Engine Integration.

Integrates Nmap into Enumerator as an external deep network service analysis
engine adapter. Nmap remains responsible for service detection, OS detection,
scripts, and network information. Enumerator handles execution orchestration,
result normalization, and workflow integration.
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
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.nmap")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class NmapProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    SERVICE = "service"
    OS = "os"
    SCRIPT = "script"
    CUSTOM = "custom"


class NmapStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


# ---------------------------------------------------------------------------
# Nmap configuration
# ---------------------------------------------------------------------------

@dataclass
class NmapConfig:
    """Nmap engine configuration."""

    nmap_path: str = ""
    timeout: int = 300
    # scan types
    service_detection: bool = True
    os_detection: bool = False
    script_scan: bool = False
    version_intensity: int = 7
    # ports
    ports: str = ""
    top_ports: str = ""
    # timing
    timing: str = "T4"  # T0-T5
    # output
    xml_output: bool = True
    # concurrency
    max_parallel: int = 10

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "nmap_path": self.nmap_path,
            "timeout": self.timeout,
            "service_detection": self.service_detection,
            "os_detection": self.os_detection,
            "script_scan": self.script_scan,
            "version_intensity": self.version_intensity,
            "ports": self.ports,
            "top_ports": self.top_ports,
            "timing": self.timing,
            "xml_output": self.xml_output,
            "max_parallel": self.max_parallel,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.version_intensity < 0 or self.version_intensity > 9:
            return False, "version_intensity must be 0-9"
        if self.timing not in ("T0", "T1", "T2", "T3", "T4", "T5"):
            return False, "timing must be T0-T5"
        return True, ""


# ---------------------------------------------------------------------------
# Nmap result models
# ---------------------------------------------------------------------------

@dataclass
class NmapService:
    """A service detected by Nmap."""

    service_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    port: int = 0
    protocol: str = "tcp"
    state: str = "open"
    service_name: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""
    cpe: List[str] = field(default_factory=list)
    scripts: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "service_id": self.service_id,
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "service_name": self.service_name,
            "product": self.product,
            "version": self.version,
            "extra_info": self.extra_info,
            "cpe": list(self.cpe),
            "scripts": dict(self.scripts),
        }


@dataclass
class NmapHost:
    """A host scanned by Nmap."""

    host_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    ip: str = ""
    hostname: str = ""
    state: str = "up"
    os_info: str = ""
    services: List[NmapService] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "host_id": self.host_id,
            "ip": self.ip,
            "hostname": self.hostname,
            "state": self.state,
            "os_info": self.os_info,
            "services": [s.to_dict() for s in self.services],
            "metadata": dict(self.metadata),
        }


@dataclass
class NmapScanResult:
    """Result of an Nmap scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    targets: List[str] = field(default_factory=list)
    profile: NmapProfile = NmapProfile.QUICK
    status: NmapStatus = NmapStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    hosts: List[NmapHost] = field(default_factory=list)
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
            "host_count": len(self.hosts),
            "service_count": sum(len(h.services) for h in self.hosts),
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }


# ---------------------------------------------------------------------------
# Nmap installation detector
# ---------------------------------------------------------------------------

class NmapInstallationDetector:
    """Detect Nmap installation on the system."""

    NMAP_BINARY_NAMES = ["nmap", "nmap.exe"]

    def __init__(self, config: Optional[NmapConfig] = None):
        self.config = config or NmapConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Nmap. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.nmap_path and os.path.exists(self.config.nmap_path):
            version = self._get_version(self.config.nmap_path)
            return True, self.config.nmap_path, version

        # 2. Check PATH
        for name in self.NMAP_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            "/usr/bin/nmap",
            "/usr/local/bin/nmap",
            "C:\\Program Files (x86)\\Nmap\\nmap.exe",
            "C:\\Program Files\\Nmap\\nmap.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get Nmap version."""
        try:
            result = subprocess.run(
                [path, "--version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "nmap" in line.lower():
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
# Nmap adapter
# ---------------------------------------------------------------------------

class NmapAdapter:
    """Adapter for Nmap. Hides Nmap-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[NmapConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or NmapConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = NmapStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = NmapInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = NmapStatus.INSTALLED
            self.config.nmap_path = path
            self._version = version
        else:
            self._status = NmapStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> NmapStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (NmapStatus.NOT_INSTALLED, NmapStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "nmap",
            "name": "Nmap",
            "type": "external_engine",
            "category": "network_analysis",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "service_detection", "os_detection", "script_scan",
                "version_detection", "port_scan",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def scan(self, targets: List[str], profile: NmapProfile = NmapProfile.QUICK,
             context: Optional[Dict[str, Any]] = None) -> NmapScanResult:
        """Run an Nmap scan against targets. Returns scan result."""
        context = context or {}
        result = NmapScanResult(targets=targets, profile=profile)

        if not self.is_installed:
            result.status = NmapStatus.ERROR
            result.errors.append("Nmap is not installed")
            return result

        result.status = NmapStatus.RUNNING

        try:
            import tempfile
            output_file = tempfile.mktemp(suffix=".xml")

            cmd = [self.config.nmap_path]

            # profile-based flags
            if profile == NmapProfile.QUICK:
                cmd.extend(["-sV", "--version-intensity", "5"])
            elif profile == NmapProfile.FULL:
                cmd.extend(["-sV", "-sC", "-O", "--version-intensity", "9"])
            elif profile == NmapProfile.SERVICE:
                cmd.extend(["-sV", "--version-intensity", str(self.config.version_intensity)])
            elif profile == NmapProfile.OS:
                cmd.extend(["-O"])
            elif profile == NmapProfile.SCRIPT:
                cmd.extend(["-sC"])

            # service detection
            if self.config.service_detection and "-sV" not in cmd:
                cmd.append("-sV")

            # os detection
            if self.config.os_detection:
                cmd.append("-O")

            # script scan
            if self.config.script_scan:
                cmd.append("-sC")

            # ports
            if self.config.ports:
                cmd.extend(["-p", self.config.ports])
            elif self.config.top_ports:
                cmd.extend(["--top-ports", self.config.top_ports])

            # timing
            cmd.append(f"-{self.config.timing}")

            # xml output
            if self.config.xml_output:
                cmd.extend(["-oX", output_file])

            # targets
            cmd.extend(targets)

            # execute
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout,
            )

            # parse XML output
            if os.path.exists(output_file):
                self._parse_xml(output_file, result)
                try:
                    os.remove(output_file)
                except Exception:  # noqa: BLE001
                    pass

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = NmapStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = NmapStatus.ERROR
            result.errors.append(f"scan timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = NmapStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("nmap scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("nmap_scan_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "hosts": len(result.hosts)})

        return result

    def _parse_xml(self, xml_path: str, result: NmapScanResult) -> None:
        """Parse Nmap XML output."""
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()

            for host_elem in root.findall("host"):
                host = NmapHost()

                # status
                status_elem = host_elem.find("status")
                if status_elem is not None:
                    host.state = status_elem.get("state", "up")

                # address
                for addr in host_elem.findall("address"):
                    addr_type = addr.get("addrtype", "")
                    if addr_type == "ipv4" or addr_type == "ipv6":
                        host.ip = addr.get("addr", "")
                    elif addr_type == "mac":
                        pass

                # hostname
                hostnames = host_elem.find("hostnames")
                if hostnames is not None:
                    hostname_elem = hostnames.find("hostname")
                    if hostname_elem is not None:
                        host.hostname = hostname_elem.get("name", "")

                # os detection
                os_elem = host_elem.find("os")
                if os_elem is not None:
                    os_match = os_elem.find("osmatch")
                    if os_match is not None:
                        host.os_info = os_match.get("name", "")

                # ports
                ports_elem = host_elem.find("ports")
                if ports_elem is not None:
                    for port_elem in ports_elem.findall("port"):
                        svc = NmapService()
                        svc.port = int(port_elem.get("portid", 0))
                        svc.protocol = port_elem.get("protocol", "tcp")

                        state_elem = port_elem.find("state")
                        if state_elem is not None:
                            svc.state = state_elem.get("state", "open")

                        service_elem = port_elem.find("service")
                        if service_elem is not None:
                            svc.service_name = service_elem.get("name", "")
                            svc.product = service_elem.get("product", "")
                            svc.version = service_elem.get("version", "")
                            svc.extra_info = service_elem.get("extrainfo", "")
                            svc.cpe = [cpe.text for cpe in service_elem.findall("cpe") if cpe.text]

                        # scripts
                        for script_elem in port_elem.findall("script"):
                            script_id = script_elem.get("id", "")
                            script_output = script_elem.get("output", "")
                            if script_id:
                                svc.scripts[script_id] = script_output

                        host.services.append(svc)

                result.hosts.append(host)

        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"XML parse failed: {exc}")
            logger.error("nmap XML parse failed: %s", exc)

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
            return True, f"Nmap {v}"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Nmap normalizer
# ---------------------------------------------------------------------------

class NmapNormalizer:
    """Normalize Nmap results into Enumerator asset intelligence."""

    def __init__(self):
        self._normalization_count = 0

    def normalize_host(self, host: NmapHost, scan_result: NmapScanResult) -> Dict[str, Any]:
        """Normalize a Nmap host into asset intelligence dict."""
        self._normalization_count += 1
        return {
            "ip": host.ip,
            "hostname": host.hostname,
            "state": host.state,
            "os_info": host.os_info,
            "services": [s.to_dict() for s in host.services],
            "service_count": len(host.services),
            "source_engine": "nmap",
            "scan_id": scan_result.scan_id,
        }

    def normalize_scan(self, scan_result: NmapScanResult) -> List[Dict[str, Any]]:
        """Normalize all hosts in a scan."""
        normalized = []
        for h in scan_result.hosts:
            normalized.append(self.normalize_host(h, scan_result))
        return normalized

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Nmap workflow integration
# ---------------------------------------------------------------------------

class NmapWorkflowIntegration:
    """Integrate Nmap into the workflow engine."""

    def __init__(self, adapter: NmapAdapter, normalizer: Optional[NmapNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or NmapNormalizer()

    def create_nmap_task(self, targets: List[str],
                         profile: NmapProfile = NmapProfile.QUICK,
                         parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Nmap."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Nmap {profile.value.title()} Scan",
            "task_type": "nmap_scan",
            "engine_id": "nmap",
            "action": f"nmap_{profile.value}_scan",
            "parameters": params,
            "engine": "nmap",
        }

    def execute_nmap_task(self, targets: List[str],
                          profile: NmapProfile = NmapProfile.QUICK,
                          context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute an Nmap scan task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.scan(targets, profile=profile, context=context)
        normalized = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (NmapStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "host_count": len(scan_result.hosts),
            "service_count": sum(len(h.services) for h in scan_result.hosts),
            "normalized": normalized,
            "errors": scan_result.errors,
        }

    def get_nmap_stage(self, targets: List[str],
                       profile: NmapProfile = NmapProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with Nmap tasks."""
        return {
            "name": "Nmap Analysis",
            "description": "Nmap network service analysis",
            "tasks": [self.create_nmap_task(targets, profile)],
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# Nmap execution worker
# ---------------------------------------------------------------------------

class NmapWorker:
    """Worker for executing Nmap scans through the worker system."""

    def __init__(self, worker_id: str, adapter: NmapAdapter,
                 normalizer: Optional[NmapNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or NmapNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str], profile: NmapProfile = NmapProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> NmapScanResult:
        """Execute an Nmap scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.scan(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Nmap worker %s error: %s", self.worker_id, exc)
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

def create_nmap_config(**kwargs) -> NmapConfig:
    return NmapConfig(**kwargs)


def create_nmap_adapter(config: Optional[NmapConfig] = None, **kwargs) -> NmapAdapter:
    return NmapAdapter(config=config, **kwargs)


def create_nmap_normalizer() -> NmapNormalizer:
    return NmapNormalizer()


def create_nmap_workflow_integration(adapter: NmapAdapter) -> NmapWorkflowIntegration:
    return NmapWorkflowIntegration(adapter=adapter)


def create_nmap_worker(worker_id: str, adapter: NmapAdapter) -> NmapWorker:
    return NmapWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "NmapProfile", "NmapStatus", "NmapConfig", "NmapService", "NmapHost", "NmapScanResult",
    "NmapInstallationDetector", "NmapAdapter",
    "NmapNormalizer", "NmapWorkflowIntegration", "NmapWorker",
    "create_nmap_config", "create_nmap_adapter", "create_nmap_normalizer",
    "create_nmap_workflow_integration", "create_nmap_worker",
]
