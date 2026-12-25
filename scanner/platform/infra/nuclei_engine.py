"""Nuclei External Engine Integration.

Integrates Nuclei (ProjectDiscovery) into Enumerator as an external
vulnerability detection engine adapter. Nuclei remains responsible for
template-based security checks. Enumerator handles execution orchestration,
result normalization, deduplication, validation, and findings lifecycle.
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

logger = logging.getLogger("enumerator.infra.nuclei")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class NucleiScanProfile(str, Enum):
    QUICK = "quick"
    FULL = "full"
    TECHNOLOGY = "technology"
    CUSTOM = "custom"


class NucleiStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


class NucleiSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_NUCLEI_SEVERITY_MAP = {
    "critical": NucleiSeverity.CRITICAL,
    "high": NucleiSeverity.HIGH,
    "medium": NucleiSeverity.MEDIUM,
    "low": NucleiSeverity.LOW,
    "info": NucleiSeverity.INFO,
    "unknown": NucleiSeverity.INFO,
}


# ---------------------------------------------------------------------------
# Nuclei configuration
# ---------------------------------------------------------------------------

@dataclass
class NucleiConfig:
    """Nuclei engine configuration."""

    nuclei_path: str = ""
    templates_path: str = ""
    timeout: int = 300
    concurrency: int = 25
    rate_limit: int = 150
    bulk_size: int = 25
    retries: int = 1
    # scan profile
    profile: NucleiScanProfile = NucleiScanProfile.QUICK
    # template selection
    tags: List[str] = field(default_factory=list)
    exclude_tags: List[str] = field(default_factory=list)
    template_ids: List[str] = field(default_factory=list)
    severity_filter: List[str] = field(default_factory=list)
    # output
    json_output: bool = True
    # scope
    follow_redirects: bool = True
    max_host_error: int = 30
    # authentication
    headers: Dict[str, str] = field(default_factory=dict)
    # update policy
    auto_update_templates: bool = False

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "nuclei_path": self.nuclei_path,
            "templates_path": self.templates_path,
            "timeout": self.timeout,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "bulk_size": self.bulk_size,
            "retries": self.retries,
            "profile": self.profile.value,
            "tags": list(self.tags),
            "exclude_tags": list(self.exclude_tags),
            "template_ids": list(self.template_ids),
            "severity_filter": list(self.severity_filter),
            "json_output": self.json_output,
            "follow_redirects": self.follow_redirects,
            "max_host_error": self.max_host_error,
            "auto_update_templates": self.auto_update_templates,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.rate_limit < 1:
            return False, "rate_limit must be >= 1"
        if self.retries < 0:
            return False, "retries must be >= 0"
        return True, ""


# ---------------------------------------------------------------------------
# Nuclei result (raw)
# ---------------------------------------------------------------------------

@dataclass
class NucleiResult:
    """A raw Nuclei detection result."""

    result_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    template_id: str = ""
    template_name: str = ""
    template_path: str = ""
    severity: NucleiSeverity = NucleiSeverity.INFO
    type: str = ""  # http, dns, tcp, etc.
    host: str = ""
    matched_at: str = ""
    extracted_results: List[str] = field(default_factory=list)
    request: str = ""
    response: str = ""
    curl_command: str = ""
    ip: str = ""
    timestamp: str = ""
    matcher_name: str = ""
    matcher_type: str = ""
    reference: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    classification: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "template_id": self.template_id,
            "template_name": self.template_name,
            "template_path": self.template_path,
            "severity": self.severity.value,
            "type": self.type,
            "host": self.host,
            "matched_at": self.matched_at,
            "extracted_results": list(self.extracted_results),
            "ip": self.ip,
            "timestamp": self.timestamp,
            "matcher_name": self.matcher_name,
            "matcher_type": self.matcher_type,
            "reference": list(self.reference),
            "tags": list(self.tags),
            "classification": dict(self.classification),
            "metadata": dict(self.metadata),
        }


@dataclass
class NucleiScanResult:
    """Result of a Nuclei scan execution."""

    scan_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    profile: NucleiScanProfile = NucleiScanProfile.QUICK
    status: NucleiStatus = NucleiStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    results: List[NucleiResult] = field(default_factory=list)
    targets_scanned: int = 0
    templates_used: int = 0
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
            "targets_scanned": self.targets_scanned,
            "templates_used": self.templates_used,
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    def result_summary(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in NucleiSeverity}
        for r in self.results:
            counts[r.severity.value] = counts.get(r.severity.value, 0) + 1
        counts["total"] = len(self.results)
        return counts


# ---------------------------------------------------------------------------
# Nuclei installation detector
# ---------------------------------------------------------------------------

class NucleiInstallationDetector:
    """Detect Nuclei installation on the system."""

    NUCLEI_BINARY_NAMES = ["nuclei", "nuclei.exe"]

    def __init__(self, config: Optional[NucleiConfig] = None):
        self.config = config or NucleiConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Nuclei. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.nuclei_path and os.path.exists(self.config.nuclei_path):
            version = self._get_version(self.config.nuclei_path)
            return True, self.config.nuclei_path, version

        # 2. Check PATH
        for name in self.NUCLEI_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "nuclei"),
            "/usr/local/bin/nuclei",
            "/usr/bin/nuclei",
            "C:\\tools\\nuclei\\nuclei.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get Nuclei version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "nuclei" in line.lower():
                    parts = line.split()
                    for p in parts:
                        if "." in p and any(c.isdigit() for c in p):
                            return p.strip().rstrip(",")
            # fallback: return first line
            lines = output.strip().split("\n")
            if lines:
                return lines[0].strip()
            return "unknown"
        except Exception:  # noqa: BLE001
            return "unknown"

    def detect_templates(self, templates_path: str = "") -> Tuple[bool, int, str]:
        """Detect Nuclei templates. Returns (found, count, path)."""
        paths_to_check = []
        if templates_path:
            paths_to_check.append(templates_path)
        if self.config.templates_path:
            paths_to_check.append(self.config.templates_path)

        # default template locations
        home = os.path.expanduser("~")
        paths_to_check.extend([
            os.path.join(home, "nuclei-templates"),
            os.path.join(home, ".local", "nuclei-templates"),
            "/opt/nuclei-templates",
        ])

        for p in paths_to_check:
            if os.path.isdir(p):
                count = 0
                for root, dirs, files in os.walk(p):
                    for f in files:
                        if f.endswith(".yaml") or f.endswith(".yml"):
                            count += 1
                if count > 0:
                    return True, count, p

        return False, 0, ""


# ---------------------------------------------------------------------------
# Nuclei adapter
# ---------------------------------------------------------------------------

class NucleiAdapter:
    """Adapter for Nuclei. Hides Nuclei-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[NucleiConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or NucleiConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = NucleiStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = NucleiInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = NucleiStatus.INSTALLED
            self.config.nuclei_path = path
            self._version = version
            # detect templates
            tmpl_found, tmpl_count, tmpl_path = self._detector.detect_templates(self.config.templates_path)
            self._templates_found = tmpl_found
            self._template_count = tmpl_count
            self._templates_path = tmpl_path
            if tmpl_path and not self.config.templates_path:
                self.config.templates_path = tmpl_path
        else:
            self._status = NucleiStatus.NOT_INSTALLED
            self._version = ""
            self._templates_found = False
            self._template_count = 0
            self._templates_path = ""

    @property
    def status(self) -> NucleiStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (NucleiStatus.NOT_INSTALLED, NucleiStatus.ERROR)

    @property
    def templates_available(self) -> bool:
        return getattr(self, "_templates_found", False)

    @property
    def template_count(self) -> int:
        return getattr(self, "_template_count", 0)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "nuclei",
            "name": "ProjectDiscovery Nuclei",
            "type": "external_engine",
            "category": "vulnerability_detection",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "templates_available": self.templates_available,
            "template_count": self.template_count,
            "capabilities": [
                "vulnerability_scan", "misconfiguration_detection",
                "exposure_detection", "technology_checks",
                "cve_detection", "default_login_detection",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def run_scan(self, targets: List[str], profile: NucleiScanProfile = NucleiScanProfile.QUICK,
                 context: Optional[Dict[str, Any]] = None) -> NucleiScanResult:
        """Run a Nuclei scan against targets. Returns scan result."""
        context = context or {}
        result = NucleiScanResult(target=", ".join(targets), profile=profile)

        if not self.is_installed:
            result.status = NucleiStatus.ERROR
            result.errors.append("Nuclei is not installed")
            return result

        result.status = NucleiStatus.RUNNING

        try:
            # build command
            cmd = [self.config.nuclei_path]

            # targets
            if len(targets) == 1:
                cmd.extend(["-u", targets[0]])
            else:
                # write targets to temp file
                import tempfile
                tf = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
                for t in targets:
                    tf.write(t + "\n")
                tf.close()
                cmd.extend(["-l", tf.name])

            # JSON output
            if self.config.json_output:
                cmd.append("-json")

            # templates path
            if self.config.templates_path:
                cmd.extend(["-t", self.config.templates_path])

            # tags
            if self.config.tags:
                cmd.extend(["-tags", ",".join(self.config.tags)])

            # exclude tags
            if self.config.exclude_tags:
                cmd.extend(["-exclude-tags", ",".join(self.config.exclude_tags)])

            # template ids
            if self.config.template_ids:
                for tid in self.config.template_ids:
                    cmd.extend(["-id", tid])

            # severity filter
            if self.config.severity_filter:
                cmd.extend(["-severity", ",".join(self.config.severity_filter)])

            # concurrency and rate limit
            cmd.extend(["-c", str(self.config.concurrency)])
            cmd.extend(["-rl", str(self.config.rate_limit)])
            cmd.extend(["-bs", str(self.config.bulk_size)])
            cmd.extend(["-retries", str(self.config.retries)])

            # timeout
            cmd.extend(["-timeout", str(self.config.timeout // 60 or 1)])

            # follow redirects
            if self.config.follow_redirects:
                cmd.append("-fr")

            # max host error
            cmd.extend(["-max-host-error", str(self.config.max_host_error)])

            # headers
            for key, val in self.config.headers.items():
                cmd.extend(["-H", f"{key}: {val}"])

            # profile-based adjustments
            if profile == NucleiScanProfile.QUICK:
                cmd.extend(["-tags", "cve,exposure,misconfig"])
            elif profile == NucleiScanProfile.TECHNOLOGY:
                techs = context.get("technologies", [])
                if techs:
                    tags = [t.lower() for t in techs]
                    cmd.extend(["-tags", ",".join(tags)])

            # execute
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout,
            )

            # parse output
            self._parse_output(proc.stdout, result)
            result.targets_scanned = len(targets)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = NucleiStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = NucleiStatus.ERROR
            result.errors.append(f"scan timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = NucleiStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("Nuclei scan failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("nuclei_scan_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "results": len(result.results)})

        return result

    def _parse_output(self, output: str, result: NucleiScanResult) -> None:
        """Parse Nuclei JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                nuclei_result = self._parse_json_result(data)
                if nuclei_result:
                    result.results.append(nuclei_result)
            except json.JSONDecodeError:
                # try to parse as plain text
                if line and not line.startswith("["):
                    pass
                continue

    def _parse_json_result(self, data: Dict[str, Any]) -> Optional[NucleiResult]:
        """Parse a single JSON result from Nuclei."""
        try:
            nr = NucleiResult()
            nr.template_id = data.get("template-id", data.get("template", ""))
            nr.template_name = data.get("info", {}).get("name", nr.template_id)
            nr.template_path = data.get("template-path", "")
            sev = data.get("info", {}).get("severity", "info").lower()
            nr.severity = _NUCLEI_SEVERITY_MAP.get(sev, NucleiSeverity.INFO)
            nr.type = data.get("type", "http")
            nr.host = data.get("host", "")
            nr.matched_at = data.get("matched-at", data.get("matched", ""))
            nr.extracted_results = data.get("extracted-results", [])
            nr.request = data.get("request", "")
            nr.response = data.get("response", "")
            nr.curl_command = data.get("curl-command", "")
            nr.ip = data.get("ip", "")
            nr.timestamp = data.get("timestamp", "")
            nr.matcher_name = data.get("matcher-name", "")
            nr.matcher_type = data.get("matcher-type", "")
            nr.reference = data.get("info", {}).get("reference", [])
            nr.tags = data.get("info", {}).get("tags", [])
            nr.classification = data.get("info", {}).get("classification", {})
            nr.metadata = data.get("meta", data.get("metadata", {}))
            return nr
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to parse Nuclei result: %s", exc)
            return None

    # -- template management --

    def list_templates(self, tag_filter: Optional[str] = None) -> List[str]:
        """List available templates."""
        templates = []
        base = self.config.templates_path
        if not base or not os.path.isdir(base):
            return templates
        for root, dirs, files in os.walk(base):
            for f in files:
                if f.endswith(".yaml") or f.endswith(".yml"):
                    rel = os.path.relpath(os.path.join(root, f), base)
                    if tag_filter:
                        # simple tag filter by path
                        if tag_filter.lower() not in rel.lower():
                            continue
                    templates.append(rel)
        return templates

    def get_template_info(self, template_id: str) -> Optional[Dict[str, Any]]:
        """Get info about a specific template."""
        base = self.config.templates_path
        if not base:
            return None
        for root, dirs, files in os.walk(base):
            for f in files:
                if f.endswith(".yaml") or f.endswith(".yml"):
                    if template_id in f:
                        path = os.path.join(root, f)
                        try:
                            import yaml
                            with open(path, "r") as fh:
                                data = yaml.safe_load(fh)
                            return {
                                "id": data.get("id", template_id),
                                "name": data.get("info", {}).get("name", ""),
                                "severity": data.get("info", {}).get("severity", ""),
                                "tags": data.get("info", {}).get("tags", []),
                                "description": data.get("info", {}).get("description", ""),
                                "path": path,
                            }
                        except Exception:  # noqa: BLE001
                            return {"id": template_id, "path": path}
        return None

    def update_templates(self) -> Tuple[bool, str]:
        """Update Nuclei templates."""
        if not self.is_installed:
            return False, "Nuclei not installed"
        try:
            proc = subprocess.run(
                [self.config.nuclei_path, "-update-templates"],
                capture_output=True, text=True, timeout=120,
            )
            if proc.returncode == 0:
                # re-detect templates
                detector = NucleiInstallationDetector(self.config)
                found, count, path = detector.detect_templates(self.config.templates_path)
                self._templates_found = found
                self._template_count = count
                if path:
                    self.config.templates_path = path
                return True, f"templates updated ({count} found)"
            return False, proc.stderr[:500]
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)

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
            version = self.version
            return True, f"Nuclei {version} ({self.template_count} templates)"
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)


# ---------------------------------------------------------------------------
# Nuclei finding normalizer
# ---------------------------------------------------------------------------

class NucleiFindingNormalizer:
    """Normalize Nuclei results into Enumerator finding candidates."""

    _CATEGORY_MAP = {
        "cve": "vulnerability",
        "exposure": "exposure",
        "misconfig": "misconfiguration",
        "default-login": "default_credentials",
        "token": "information_disclosure",
        "rce": "vulnerability",
        "sqli": "injection",
        "xss": "injection",
        "lfi": "vulnerability",
        "ssrf": "vulnerability",
        "redirect": "vulnerability",
        "takeover": "vulnerability",
    }

    def __init__(self):
        self._normalization_count = 0

    def normalize_result(self, result: NucleiResult, scan_result: NucleiScanResult) -> Dict[str, Any]:
        """Normalize a Nuclei result into a finding candidate dict."""
        self._normalization_count += 1

        # determine category from tags
        category = "vulnerability"
        for tag in result.tags:
            if tag.lower() in self._CATEGORY_MAP:
                category = self._CATEGORY_MAP[tag.lower()]
                break
        # also check template_id
        for key, cat in self._CATEGORY_MAP.items():
            if key in result.template_id.lower():
                category = cat
                break

        # determine confidence (Nuclei results are generally high confidence)
        confidence = 0.85
        if result.matcher_type == "word":
            confidence = 0.8
        elif result.matcher_type == "regex":
            confidence = 0.75
        elif result.extracted_results:
            confidence = 0.9

        # build evidence
        evidence = {
            "source_engine": "nuclei",
            "detection_type": result.template_name or result.template_id,
            "data": ", ".join(result.extracted_results) if result.extracted_results else result.template_id,
            "request": result.request,
            "response": result.response,
            "fingerprint": f"nuclei:{result.template_id}:{result.matcher_name}",
            "confidence": confidence,
            "metadata": {
                "template_id": result.template_id,
                "template_name": result.template_name,
                "template_path": result.template_path,
                "matched_at": result.matched_at,
                "host": result.host,
                "ip": result.ip,
                "type": result.type,
                "matcher_name": result.matcher_name,
                "matcher_type": result.matcher_type,
                "tags": result.tags,
                "reference": result.reference,
                "classification": result.classification,
                "scan_id": scan_result.scan_id,
                "profile": scan_result.profile.value,
                "curl_command": result.curl_command,
            },
        }

        # affected asset
        asset = result.host
        if "://" in asset:
            from urllib.parse import urlparse
            asset = urlparse(asset).hostname or asset

        return {
            "title": result.template_name or result.template_id,
            "description": f"Detected by Nuclei template: {result.template_id}",
            "category": category,
            "vulnerability_type": result.template_id,
            "source_engine": "nuclei",
            "affected_asset": asset,
            "affected_endpoint": result.matched_at or result.host,
            "affected_technology": "",
            "initial_severity": result.severity.value,
            "initial_confidence": confidence,
            "raw_output": result.response[:500] if result.response else "",
            "evidence": [evidence],
            "cve_ids": self._extract_cves(result),
            "references": result.reference,
            "tags": result.tags,
            "remediation": "",
        }

    def normalize_scan(self, scan_result: NucleiScanResult) -> List[Dict[str, Any]]:
        """Normalize all results in a scan."""
        candidates = []
        for r in scan_result.results:
            candidate = self.normalize_result(r, scan_result)
            candidates.append(candidate)
        return candidates

    def _extract_cves(self, result: NucleiResult) -> List[str]:
        """Extract CVE IDs from classification or tags."""
        cves = []
        # from classification
        cve_id = result.classification.get("cve-id", result.classification.get("cve_id", ""))
        if cve_id:
            if isinstance(cve_id, list):
                cves.extend(cve_id)
            else:
                cves.append(str(cve_id))
        # from tags
        for tag in result.tags:
            if tag.lower().startswith("cve-"):
                cves.append(tag)
        # from template_id
        if "cve-" in result.template_id.lower():
            parts = result.template_id.lower().split("cve-")
            if len(parts) > 1:
                cve_part = parts[1].split("-")[0] if "-" in parts[1] else parts[1]
                # try to reconstruct CVE ID
                cve_candidate = "CVE-" + parts[1].upper().replace("_", "-")
                if cve_candidate not in cves:
                    cves.append(cve_candidate)
        return list(set(cves))

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Nuclei workflow integration
# ---------------------------------------------------------------------------

class NucleiWorkflowIntegration:
    """Integrate Nuclei into the workflow engine."""

    def __init__(self, adapter: NucleiAdapter, normalizer: Optional[NucleiFindingNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or NucleiFindingNormalizer()

    def create_nuclei_task(self, targets: List[str],
                           profile: NucleiScanProfile = NucleiScanProfile.QUICK,
                           parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Nuclei."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Nuclei {profile.value.title()} Scan",
            "task_type": "nuclei_scan",
            "engine_id": "nuclei",
            "action": f"nuclei_{profile.value}_scan",
            "parameters": params,
            "engine": "nuclei",
        }

    def execute_nuclei_task(self, targets: List[str],
                            profile: NucleiScanProfile = NucleiScanProfile.QUICK,
                            context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Nuclei scan task. Returns result dict for workflow."""
        context = context or {}

        # dynamic target selection based on technologies
        techs = context.get("technologies", [])
        if techs and profile == NucleiScanProfile.TECHNOLOGY:
            # adjust tags based on detected technologies
            adapter_config = self.adapter.config
            adapter_config.tags = [t.lower() for t in techs]

        scan_result = self.adapter.run_scan(targets, profile=profile, context=context)
        candidates = self.normalizer.normalize_scan(scan_result)

        return {
            "status": "ok" if scan_result.status not in (NucleiStatus.ERROR,) else "error",
            "scan_id": scan_result.scan_id,
            "targets": targets,
            "profile": profile.value,
            "result_count": len(scan_result.results),
            "candidates": candidates,
            "errors": scan_result.errors,
            "result_summary": scan_result.result_summary(),
        }

    def get_nuclei_stage(self, targets: List[str],
                         profile: NucleiScanProfile = NucleiScanProfile.QUICK) -> Dict[str, Any]:
        """Create a workflow stage with Nuclei tasks."""
        return {
            "name": "Nuclei Analysis",
            "description": "Nuclei vulnerability detection",
            "tasks": [self.create_nuclei_task(targets, profile)],
            "parallel": False,
        }

    def select_templates_for_technology(self, technology: str) -> List[str]:
        """Select relevant template tags for a detected technology."""
        tech_lower = technology.lower()
        tag_map = {
            "wordpress": ["wordpress", "wp"],
            "apache": ["apache"],
            "nginx": ["nginx"],
            "iis": ["iis"],
            "tomcat": ["tomcat"],
            "jenkins": ["jenkins"],
            "gitlab": ["gitlab"],
            "jira": ["jira"],
            "confluence": ["confluence"],
            "drupal": ["drupal"],
            "joomla": ["joomla"],
            "magento": ["magento"],
            "spring": ["spring"],
            "laravel": ["laravel"],
            "django": ["django"],
            "flask": ["flask"],
            "fastapi": ["fastapi"],
            "express": ["express", "nodejs"],
            "react": ["react"],
            "angular": ["angular"],
            "vue": ["vue"],
        }
        return tag_map.get(tech_lower, [tech_lower])


# ---------------------------------------------------------------------------
# Nuclei execution worker
# ---------------------------------------------------------------------------

class NucleiWorker:
    """Worker for executing Nuclei scans through the worker system."""

    def __init__(self, worker_id: str, adapter: NucleiAdapter,
                 normalizer: Optional[NucleiFindingNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or NucleiFindingNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str],
                profile: NucleiScanProfile = NucleiScanProfile.QUICK,
                context: Optional[Dict[str, Any]] = None) -> NucleiScanResult:
        """Execute a Nuclei scan."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.run_scan(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Nuclei worker %s error: %s", self.worker_id, exc)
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

def create_nuclei_config(**kwargs) -> NucleiConfig:
    return NucleiConfig(**kwargs)


def create_nuclei_adapter(config: Optional[NucleiConfig] = None, **kwargs) -> NucleiAdapter:
    return NucleiAdapter(config=config, **kwargs)


def create_nuclei_normalizer() -> NucleiFindingNormalizer:
    return NucleiFindingNormalizer()


def create_nuclei_workflow_integration(adapter: NucleiAdapter) -> NucleiWorkflowIntegration:
    return NucleiWorkflowIntegration(adapter=adapter)


def create_nuclei_worker(worker_id: str, adapter: NucleiAdapter) -> NucleiWorker:
    return NucleiWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "NucleiScanProfile", "NucleiStatus", "NucleiSeverity",
    "NucleiConfig", "NucleiResult", "NucleiScanResult",
    "NucleiInstallationDetector", "NucleiAdapter",
    "NucleiFindingNormalizer", "NucleiWorkflowIntegration", "NucleiWorker",
    "create_nuclei_config", "create_nuclei_adapter", "create_nuclei_normalizer",
    "create_nuclei_workflow_integration", "create_nuclei_worker",
]
