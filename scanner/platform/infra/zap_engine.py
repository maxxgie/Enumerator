"""OWASP ZAP External Engine Integration.

Integrates OWASP ZAP into Enumerator as an external security engine adapter.
ZAP remains responsible for web crawling, passive analysis, active scanning,
and web application testing. Enumerator handles execution management, workflow
integration, result collection, normalization, and findings pipeline.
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

logger = logging.getLogger("enumerator.infra.zap")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ZapScanMode(str, Enum):
    PASSIVE = "passive"
    SPIDER = "spider"
    ACTIVE = "active"
    API = "api"
    FULL = "full"


class ZapStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    STARTING = "starting"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


class ZapRiskLevel(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


_ZAP_RISK_MAP = {
    "0": ZapRiskLevel.INFO,
    "1": ZapRiskLevel.LOW,
    "2": ZapRiskLevel.MEDIUM,
    "3": ZapRiskLevel.HIGH,
    "Informational": ZapRiskLevel.INFO,
    "Low": ZapRiskLevel.LOW,
    "Medium": ZapRiskLevel.MEDIUM,
    "High": ZapRiskLevel.HIGH,
}


# ---------------------------------------------------------------------------
# ZAP configuration
# ---------------------------------------------------------------------------

@dataclass
class ZapConfig:
    """ZAP engine configuration."""

    zap_path: str = ""
    api_key: str = ""
    api_host: str = "127.0.0.1"
    api_port: int = 8080
    timeout: int = 300
    max_children: int = 10
    thread_count: int = 5
    scan_policy: str = "Default Policy"
    intensity: str = "MEDIUM"  # LOW, MEDIUM, HIGH
    context_name: str = ""
    user: str = ""
    # authentication
    auth_method: str = ""  # form, json, script
    auth_url: str = ""
    auth_username: str = ""
    auth_password_ref: str = ""  # reference to secret manager
    session_cookie: str = ""
    # scope
    in_scope_only: bool = True
    max_depth: int = 5
    # output
    report_format: str = "json"

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        d = {
            "zap_path": self.zap_path,
            "api_host": self.api_host,
            "api_port": self.api_port,
            "timeout": self.timeout,
            "max_children": self.max_children,
            "thread_count": self.thread_count,
            "scan_policy": self.scan_policy,
            "intensity": self.intensity,
            "context_name": self.context_name,
            "auth_method": self.auth_method,
            "auth_url": self.auth_url,
            "in_scope_only": self.in_scope_only,
            "max_depth": self.max_depth,
            "report_format": self.report_format,
        }
        if mask_sensitive:
            d["api_key"] = "***" if self.api_key else ""
            d["auth_username"] = self.auth_username  # username not sensitive
            d["auth_password_ref"] = self.auth_password_ref
        else:
            d["api_key"] = self.api_key
        return d

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.api_port < 1 or self.api_port > 65535:
            return False, "invalid API port"
        if self.thread_count < 1:
            return False, "thread_count must be >= 1"
        if self.intensity not in ("LOW", "MEDIUM", "HIGH"):
            return False, "intensity must be LOW, MEDIUM, or HIGH"
        return True, ""


# ---------------------------------------------------------------------------
# ZAP alert (raw result)
# ---------------------------------------------------------------------------

@dataclass
class ZapAlert:
    """A raw ZAP alert."""

    alert_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    zap_alert_id: str = ""
    name: str = ""
    risk: ZapRiskLevel = ZapRiskLevel.INFO
    confidence: str = "Medium"
    url: str = ""
    method: str = "GET"
    param: str = ""
    attack: str = ""
    evidence: str = ""
    description: str = ""
    solution: str = ""
    reference: str = ""
    cwe_id: str = ""
    wasc_id: str = ""
    plugin_id: str = ""
    timestamp: float = field(default_factory=time.monotonic)
    request_header: str = ""
    response_header: str = ""
    request_body: str = ""
    response_body: str = ""

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "zap_alert_id": self.zap_alert_id,
            "name": self.name,
            "risk": self.risk.value,
            "confidence": self.confidence,
            "url": self.url,
            "method": self.method,
            "param": self.param,
            "attack": self.attack,
            "evidence": self.evidence,
            "description": self.description,
            "solution": self.solution,
            "reference": self.reference,
            "cwe_id": self.cwe_id,
            "wasc_id": self.wasc_id,
            "plugin_id": self.plugin_id,
            "timestamp": self.timestamp,
        }


# ---------------------------------------------------------------------------
# ZAP scan result
# ---------------------------------------------------------------------------

@dataclass
class ZapScanResult:
    """Result of a ZAP scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    scan_mode: ZapScanMode = ZapScanMode.PASSIVE
    status: ZapStatus = ZapStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    alerts: List[ZapAlert] = field(default_factory=list)
    urls_found: int = 0
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "scan_mode": self.scan_mode.value,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "alert_count": len(self.alerts),
            "urls_found": self.urls_found,
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    def alert_summary(self) -> Dict[str, int]:
        counts = {r.value: 0 for r in ZapRiskLevel}
        for a in self.alerts:
            counts[a.risk.value] = counts.get(a.risk.value, 0) + 1
        counts["total"] = len(self.alerts)
        return counts


# ---------------------------------------------------------------------------
# ZAP installation detector
# ---------------------------------------------------------------------------

class ZapInstallationDetector:
    """Detect ZAP installation on the system."""

    ZAP_BINARY_NAMES = ["zap.sh", "zap.bat", "zap", "ZAP.sh", "ZAP.bat"]
    ZAP_PATHS = [
        "/usr/share/zaproxy",
        "/opt/zaproxy",
        "/Applications/OWASP ZAP.app",
        "C:\\Program Files\\OWASP\\Zed Attack Proxy",
        "C:\\Program Files (x86)\\OWASP\\Zed Attack Proxy",
    ]

    def __init__(self, config: Optional[ZapConfig] = None):
        self.config = config or ZapConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect ZAP. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.zap_path and os.path.exists(self.config.zap_path):
            version = self._get_version(self.config.zap_path)
            return True, self.config.zap_path, version

        # 2. Check PATH
        for name in self.ZAP_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        for base in self.ZAP_PATHS:
            if os.path.isdir(base):
                for name in self.ZAP_BINARY_NAMES:
                    candidate = os.path.join(base, name)
                    if os.path.exists(candidate):
                        version = self._get_version(candidate)
                        return True, candidate, version

        # 4. Check for zaproxy jar
        for base in self.ZAP_PATHS:
            if os.path.isdir(base):
                for root, dirs, files in os.walk(base):
                    for f in files:
                        if f.endswith(".jar") and "zap" in f.lower():
                            return True, os.path.join(root, f), "unknown"

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get ZAP version from binary."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            # parse version
            for line in output.split("\n"):
                if "version" in line.lower() or "ZAP" in line:
                    # extract version number
                    parts = line.split()
                    for p in parts:
                        if "." in p and any(c.isdigit() for c in p):
                            return p.strip()
            return "unknown"
        except Exception:  # noqa: BLE001
            return "unknown"

    def check_api_available(self, host: str = "127.0.0.1", port: int = 8080) -> bool:
        """Check if ZAP API is available."""
        try:
            import urllib.request
            url = f"http://{host}:{port}/JSON/core/view/version/"
            req = urllib.request.urlopen(url, timeout=5)
            return req.status == 200
        except Exception:  # noqa: BLE001
            return False


# ---------------------------------------------------------------------------
# ZAP adapter
# ---------------------------------------------------------------------------

class ZapAdapter:
    """Adapter for OWASP ZAP. Hides ZAP-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[ZapConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or ZapConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = ZapStatus.NOT_INSTALLED
        self._process: Optional[subprocess.Popen] = None
        self._lock = threading.RLock()
        self._detector = ZapInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = ZapStatus.INSTALLED
            self.config.zap_path = path
            self._version = version
        else:
            self._status = ZapStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> ZapStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (ZapStatus.NOT_INSTALLED, ZapStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "zap",
            "name": "OWASP ZAP",
            "type": "external_engine",
            "category": "web_application_security",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "api_available": self._detector.check_api_available(
                self.config.api_host, self.config.api_port
            ) if self.is_installed else False,
            "capabilities": [
                "spider", "passive_scan", "active_scan", "api_scan",
                "authenticated_scan", "ajax_spider",
            ],
            "config": self.config.to_dict(),
        }

    # -- lifecycle --

    def start(self) -> Tuple[bool, str]:
        """Start ZAP instance. Returns (ok, error)."""
        with self._lock:
            if self._status == ZapStatus.RUNNING:
                return True, "already running"
            if not self.is_installed:
                return False, "ZAP is not installed"

            self._status = ZapStatus.STARTING
            try:
                # build command
                cmd = [self.config.zap_path]
                if self.config.api_key:
                    cmd.extend(["-config", f"api.key={self.config.api_key}"])
                cmd.extend(["-port", str(self.config.api_port)])
                cmd.append("-daemon")

                self._process = subprocess.Popen(
                    cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )

                # wait for API
                for _ in range(30):
                    time.sleep(1)
                    if self._detector.check_api_available(self.config.api_host, self.config.api_port):
                        self._status = ZapStatus.RUNNING
                        if self.audit_logger:
                            self.audit_logger.log("zap_started", resource="zap",
                                                  details={"port": self.config.api_port})
                        return True, ""
                self._status = ZapStatus.ERROR
                return False, "ZAP API did not become available"
            except Exception as exc:  # noqa: BLE001
                self._status = ZapStatus.ERROR
                logger.error("failed to start ZAP: %s", exc)
                return False, str(exc)

    def stop(self) -> Tuple[bool, str]:
        """Stop ZAP instance."""
        with self._lock:
            if self._status not in (ZapStatus.RUNNING, ZapStatus.STARTING):
                return True, "not running"
            try:
                # try graceful shutdown via API
                self._api_call("core", "action", "shutdown")
                time.sleep(2)
            except Exception:  # noqa: BLE001
                pass
            if self._process:
                try:
                    self._process.terminate()
                    self._process.wait(timeout=10)
                except Exception:  # noqa: BLE001
                    try:
                        self._process.kill()
                    except Exception:  # noqa: BLE001
                        pass
            self._status = ZapStatus.STOPPED
            if self.audit_logger:
                self.audit_logger.log("zap_stopped", resource="zap")
            return True, ""

    def health_check(self) -> Tuple[bool, str]:
        """Check ZAP health."""
        if not self.is_installed:
            return False, "not installed"
        api_ok = self._detector.check_api_available(self.config.api_host, self.config.api_port)
        if api_ok:
            try:
                version = self._api_call("core", "view", "version")
                return True, f"ZAP {version} running"
            except Exception as exc:  # noqa: BLE001
                return False, str(exc)
        return False, "API not available"

    # -- API communication --

    def _api_call(self, component: str, action_type: str, action: str,
                  params: Optional[Dict[str, str]] = None) -> Any:
        """Make a ZAP API call."""
        import urllib.request
        import urllib.parse

        base_url = f"http://{self.config.api_host}:{self.config.api_port}"
        params = params or {}
        if self.config.api_key:
            params["apikey"] = self.config.api_key

        if action_type == "action":
            url = f"{base_url}/JSON/{component}/action/{action}/"
        elif action_type == "view":
            url = f"{base_url}/JSON/{component}/view/{action}/"
        else:
            url = f"{base_url}/JSON/{component}/{action_type}/{action}/"

        if params:
            url += "?" + urllib.parse.urlencode(params)

        try:
            req = urllib.request.urlopen(url, timeout=self.config.timeout)
            data = json.loads(req.read().decode())
            return data
        except Exception as exc:  # noqa: BLE001
            logger.error("ZAP API call failed: %s %s - %s", component, action, exc)
            raise

    # -- scan execution --

    def run_scan(self, target: str, mode: ZapScanMode = ZapScanMode.PASSIVE,
                 context: Optional[Dict[str, Any]] = None) -> ZapScanResult:
        """Run a ZAP scan against a target. Returns scan result."""
        context = context or {}
        result = ZapScanResult(target=target, scan_mode=mode)

        if not self.is_installed:
            result.status = ZapStatus.ERROR
            result.errors.append("ZAP is not installed")
            return result

        # ensure ZAP is running
        if self._status != ZapStatus.RUNNING:
            ok, err = self.start()
            if not ok:
                result.status = ZapStatus.ERROR
                result.errors.append(f"failed to start ZAP: {err}")
                return result

        result.status = ZapStatus.RUNNING

        try:
            # 1. Access target (spider/seed)
            if mode in (ZapScanMode.SPIDER, ZapScanMode.ACTIVE, ZapScanMode.FULL):
                self._run_spider(target, result)

            # 2. Passive scan (always runs)
            self._run_passive_scan(target, result)

            # 3. Active scan
            if mode in (ZapScanMode.ACTIVE, ZapScanMode.FULL):
                self._run_active_scan(target, result)

            # 4. API scan
            if mode == ZapScanMode.API:
                self._run_api_scan(target, result, context)

            # 5. Collect alerts
            self._collect_alerts(target, result)

            result.status = ZapStatus.STOPPED
            result.completed_at = time.monotonic()

        except Exception as exc:  # noqa: BLE001
            result.status = ZapStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("ZAP scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("zap_scan_completed", resource=target,
                                  details={"mode": mode.value, "alerts": len(result.alerts)})

        return result

    def _run_spider(self, target: str, result: ZapScanResult) -> None:
        """Run spider scan."""
        try:
            # start spider
            params = {"url": target, "maxChildren": str(self.config.max_children)}
            resp = self._api_call("spider", "action", "scan", params)
            scan_id = resp.get("scan", "0")

            # poll for completion
            for _ in range(self.config.timeout // 2):
                time.sleep(2)
                status_resp = self._api_call("spider", "view", "status", {"scanId": scan_id})
                progress = int(status_resp.get("status", "0"))
                if progress >= 100:
                    break

            # get URLs found
            urls_resp = self._api_call("spider", "view", "results", {"scanId": scan_id})
            urls = urls_resp.get("results", [])
            result.urls_found = len(urls)
            result.metadata["spider_urls"] = urls[:100]  # limit

        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"spider failed: {exc}")
            logger.error("spider failed: %s", exc)

    def _run_passive_scan(self, target: str, result: ZapScanResult) -> None:
        """Wait for passive scan to complete."""
        try:
            # passive scan runs automatically; just wait
            for _ in range(min(30, self.config.timeout // 5)):
                time.sleep(1)
                status_resp = self._api_call("pscan", "view", "recordsToScan")
                remaining = int(status_resp.get("recordsToScan", "0"))
                if remaining == 0:
                    break
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"passive scan wait failed: {exc}")

    def _run_active_scan(self, target: str, result: ZapScanResult) -> None:
        """Run active scan."""
        try:
            params = {
                "url": target,
                "recurse": "true",
                "inScopeOnly": str(self.config.in_scope_only).lower(),
                "scanPolicyName": self.config.scan_policy,
            }
            resp = self._api_call("ascan", "action", "scan", params)
            scan_id = resp.get("scan", "0")

            # poll for completion
            for _ in range(self.config.timeout // 2):
                time.sleep(2)
                status_resp = self._api_call("ascan", "view", "status", {"scanId": scan_id})
                progress = int(status_resp.get("status", "0"))
                if progress >= 100:
                    break
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"active scan failed: {exc}")
            logger.error("active scan failed: %s", exc)

    def _run_api_scan(self, target: str, result: ZapScanResult,
                      context: Dict[str, Any]) -> None:
        """Run API scan (OpenAPI)."""
        try:
            api_spec = context.get("api_spec_url", "")
            if api_spec:
                params = {"url": api_spec, "name": "API Scan"}
                self._api_call("openapi", "action", "importUrl", params)
                # run active scan on imported endpoints
                self._run_active_scan(target, result)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"API scan failed: {exc}")

    def _collect_alerts(self, target: str, result: ZapScanResult) -> None:
        """Collect alerts from ZAP."""
        try:
            params = {"baseurl": target} if target else {}
            resp = self._api_call("core", "view", "alerts", params)
            alerts_data = resp.get("alerts", [])

            for a in alerts_data:
                alert = ZapAlert(
                    zap_alert_id=str(a.get("id", "")),
                    name=a.get("name", ""),
                    risk=_ZAP_RISK_MAP.get(str(a.get("risk", "0")), ZapRiskLevel.INFO),
                    confidence=a.get("confidence", "Medium"),
                    url=a.get("url", ""),
                    method=a.get("method", "GET"),
                    param=a.get("param", ""),
                    attack=a.get("attack", ""),
                    evidence=a.get("evidence", ""),
                    description=a.get("description", ""),
                    solution=a.get("solution", ""),
                    reference=a.get("reference", ""),
                    cwe_id=str(a.get("cweid", "")),
                    wasc_id=str(a.get("wascid", "")),
                    plugin_id=str(a.get("pluginId", "")),
                )
                result.alerts.append(alert)

        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"alert collection failed: {exc}")
            logger.error("alert collection failed: %s", exc)

    # -- configuration --

    def update_config(self, updates: Dict[str, Any]) -> Tuple[bool, str]:
        """Update ZAP configuration."""
        for key, value in updates.items():
            if hasattr(self.config, key):
                setattr(self.config, key, value)
        ok, err = self.config.validate()
        if not ok:
            return False, err
        return True, ""

    def get_config(self) -> Dict[str, Any]:
        return self.config.to_dict()


# ---------------------------------------------------------------------------
# ZAP finding normalizer
# ---------------------------------------------------------------------------

class ZapFindingNormalizer:
    """Normalize ZAP alerts into Enumerator finding candidates."""

    _SEVERITY_MAP = {
        ZapRiskLevel.CRITICAL: "critical",
        ZapRiskLevel.HIGH: "high",
        ZapRiskLevel.MEDIUM: "medium",
        ZapRiskLevel.LOW: "low",
        ZapRiskLevel.INFO: "info",
    }

    _CATEGORY_MAP = {
        "Cross Site Scripting": "injection",
        "SQL Injection": "injection",
        "Command Injection": "injection",
        "Path Traversal": "vulnerability",
        "Remote Code Execution": "vulnerability",
        "Missing": "misconfiguration",
        "Cookie": "misconfiguration",
        "Header": "security_header",
        "Information Disclosure": "information_disclosure",
        "Authentication": "authentication",
        "Session": "authentication",
    }

    def __init__(self):
        self._normalization_count = 0

    def normalize_alert(self, alert: ZapAlert, scan_result: ZapScanResult) -> Dict[str, Any]:
        """Normalize a ZAP alert into a finding candidate dict."""
        self._normalization_count += 1

        # determine category
        category = "other"
        for key, cat in self._CATEGORY_MAP.items():
            if key.lower() in alert.name.lower():
                category = cat
                break

        # determine confidence
        conf_map = {"High": 0.9, "Medium": 0.7, "Low": 0.4}
        confidence = conf_map.get(alert.confidence, 0.5)

        # build evidence
        evidence = {
            "source_engine": "zap",
            "detection_type": alert.name,
            "data": alert.evidence or alert.description,
            "request": alert.request_header,
            "response": alert.response_header,
            "fingerprint": f"zap:{alert.plugin_id}:{alert.cwe_id}",
            "confidence": confidence,
            "metadata": {
                "zap_alert_id": alert.zap_alert_id,
                "url": alert.url,
                "method": alert.method,
                "param": alert.param,
                "attack": alert.attack,
                "cwe_id": alert.cwe_id,
                "wasc_id": alert.wasc_id,
                "plugin_id": alert.plugin_id,
                "solution": alert.solution,
                "reference": alert.reference,
                "scan_id": scan_result.scan_id,
                "scan_mode": scan_result.scan_mode.value,
            },
        }

        return {
            "title": alert.name,
            "description": alert.description,
            "category": category,
            "vulnerability_type": alert.name.lower().replace(" ", "_"),
            "source_engine": "zap",
            "affected_asset": self._extract_host(alert.url),
            "affected_endpoint": alert.url,
            "affected_technology": "",
            "initial_severity": self._SEVERITY_MAP.get(alert.risk, "info"),
            "initial_confidence": confidence,
            "raw_output": alert.evidence,
            "evidence": [evidence],
            "cwe_ids": [alert.cwe_id] if alert.cwe_id and alert.cwe_id != "0" else [],
            "references": [alert.reference] if alert.reference else [],
            "remediation": alert.solution,
        }

    def normalize_scan(self, scan_result: ZapScanResult) -> List[Dict[str, Any]]:
        """Normalize all alerts in a scan result."""
        candidates = []
        for alert in scan_result.alerts:
            candidate = self.normalize_alert(alert, scan_result)
            candidates.append(candidate)
        return candidates

    def _extract_host(self, url: str) -> str:
        """Extract host from URL."""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return parsed.hostname or url
        except Exception:  # noqa: BLE001
            return url

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# ZAP workflow integration
# ---------------------------------------------------------------------------

class ZapWorkflowIntegration:
    """Integrate ZAP into the workflow engine."""

    def __init__(self, adapter: ZapAdapter, normalizer: Optional[ZapFindingNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or ZapFindingNormalizer()

    def create_zap_task(self, target: str, mode: ZapScanMode = ZapScanMode.PASSIVE,
                        parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for ZAP."""
        params = parameters or {}
        params["target"] = target
        params["mode"] = mode.value
        return {
            "name": f"ZAP {mode.value.title()} Scan",
            "task_type": "zap_scan",
            "engine_id": "zap",
            "action": f"zap_{mode.value}_scan",
            "parameters": params,
            "engine": "zap",
        }

    def execute_zap_task(self, target: str, mode: ZapScanMode = ZapScanMode.PASSIVE,
                         context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a ZAP scan task. Returns result dict for workflow."""
        context = context or {}
        scan_result = self.adapter.run_scan(target, mode=mode, context=context)

        # normalize alerts
        candidates = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (ZapStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "target": target,
            "mode": mode.value,
            "alert_count": len(scan_result.alerts),
            "urls_found": scan_result.urls_found,
            "candidates": candidates,
            "errors": scan_result.errors,
            "alert_summary": scan_result.alert_summary(),
        }

    def get_zap_stage(self, target: str, modes: Optional[List[ZapScanMode]] = None) -> Dict[str, Any]:
        """Create a workflow stage with ZAP tasks."""
        modes = modes or [ZapScanMode.PASSIVE, ZapScanMode.SPIDER]
        tasks = []
        for mode in modes:
            tasks.append(self.create_zap_task(target, mode))
        return {
            "name": "ZAP Analysis",
            "description": "OWASP ZAP web application security analysis",
            "tasks": tasks,
            "parallel": False,
        }


# ---------------------------------------------------------------------------
# ZAP execution worker
# ---------------------------------------------------------------------------

class ZapWorker:
    """Worker for executing ZAP scans through the worker system."""

    def __init__(self, worker_id: str, adapter: ZapAdapter,
                 normalizer: Optional[ZapFindingNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or ZapFindingNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, target: str, mode: ZapScanMode = ZapScanMode.PASSIVE,
                context: Optional[Dict[str, Any]] = None) -> ZapScanResult:
        """Execute a ZAP scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.run_scan(target, mode=mode, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("ZAP worker %s error: %s", self.worker_id, exc)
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

def create_zap_config(**kwargs) -> ZapConfig:
    return ZapConfig(**kwargs)


def create_zap_adapter(config: Optional[ZapConfig] = None, **kwargs) -> ZapAdapter:
    return ZapAdapter(config=config, **kwargs)


def create_zap_normalizer() -> ZapFindingNormalizer:
    return ZapFindingNormalizer()


def create_zap_workflow_integration(adapter: ZapAdapter) -> ZapWorkflowIntegration:
    return ZapWorkflowIntegration(adapter=adapter)


def create_zap_worker(worker_id: str, adapter: ZapAdapter) -> ZapWorker:
    return ZapWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "ZapScanMode", "ZapStatus", "ZapRiskLevel",
    "ZapConfig", "ZapAlert", "ZapScanResult",
    "ZapInstallationDetector", "ZapAdapter",
    "ZapFindingNormalizer", "ZapWorkflowIntegration", "ZapWorker",
    "create_zap_config", "create_zap_adapter", "create_zap_normalizer",
    "create_zap_workflow_integration", "create_zap_worker",
]
