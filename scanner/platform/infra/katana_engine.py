"""Katana External Engine Integration.

Integrates ProjectDiscovery Katana into Enumerator as an external web crawling
and endpoint discovery engine adapter. Katana remains responsible for crawling,
JavaScript analysis, URL extraction, and form discovery. Enumerator handles
target management, workflow orchestration, result normalization, endpoint
intelligence, relationship mapping, and feeding downstream engines.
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
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger("enumerator.infra.katana")

# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class KatanaCrawlProfile(str, Enum):
    FAST = "fast"
    DEEP = "deep"
    API = "api"
    CUSTOM = "custom"


class KatanaStatus(str, Enum):
    NOT_INSTALLED = "not_installed"
    INSTALLED = "installed"
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"


class KatanaMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"


# ---------------------------------------------------------------------------
# Katana configuration
# ---------------------------------------------------------------------------

@dataclass
class KatanaConfig:
    """Katana engine configuration."""

    katana_path: str = ""
    timeout: int = 300
    depth: int = 3
    concurrency: int = 10
    rate_limit: int = 100
    delay: int = 0
    # crawl options
    js_crawl: bool = True
    form_extraction: bool = True
    headless: bool = False
    scope: List[str] = field(default_factory=list)
    exclude: List[str] = field(default_factory=list)
    # output
    json_output: bool = True
    # scope rules
    in_scope_only: bool = True
    # authentication
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: str = ""
    # crawl profile
    profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST

    def to_dict(self, mask_sensitive: bool = True) -> dict:
        return {
            "katana_path": self.katana_path,
            "timeout": self.timeout,
            "depth": self.depth,
            "concurrency": self.concurrency,
            "rate_limit": self.rate_limit,
            "delay": self.delay,
            "js_crawl": self.js_crawl,
            "form_extraction": self.form_extraction,
            "headless": self.headless,
            "scope": list(self.scope),
            "exclude": list(self.exclude),
            "json_output": self.json_output,
            "in_scope_only": self.in_scope_only,
            "profile": self.profile.value,
        }

    def validate(self) -> Tuple[bool, str]:
        if self.timeout < 10:
            return False, "timeout must be >= 10 seconds"
        if self.depth < 1:
            return False, "depth must be >= 1"
        if self.concurrency < 1:
            return False, "concurrency must be >= 1"
        if self.rate_limit < 1:
            return False, "rate_limit must be >= 1"
        return True, ""


# ---------------------------------------------------------------------------
# Katana result models
# ---------------------------------------------------------------------------

@dataclass
class KatanaEndpoint:
    """A discovered endpoint from Katana."""

    endpoint_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url: str = ""
    method: str = "GET"
    path: str = ""
    host: str = ""
    scheme: str = "https"
    parameters: List[str] = field(default_factory=list)
    query_params: Dict[str, str] = field(default_factory=dict)
    body_params: List[str] = field(default_factory=list)
    status_code: int = 0
    content_type: str = ""
    content_length: int = 0
    source: str = "katana"
    tags: List[str] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    forms: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "endpoint_id": self.endpoint_id,
            "url": self.url,
            "method": self.method,
            "path": self.path,
            "host": self.host,
            "scheme": self.scheme,
            "parameters": list(self.parameters),
            "query_params": dict(self.query_params),
            "body_params": list(self.body_params),
            "status_code": self.status_code,
            "content_type": self.content_type,
            "content_length": self.content_length,
            "source": self.source,
            "tags": list(self.tags),
            "js_files": list(self.js_files),
            "forms": list(self.forms),
            "timestamp": self.timestamp,
            "metadata": dict(self.metadata),
        }


@dataclass
class KatanaForm:
    """A discovered form from Katana."""

    form_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url: str = ""
    action: str = ""
    method: str = "POST"
    fields: List[str] = field(default_factory=list)
    field_types: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "form_id": self.form_id,
            "url": self.url,
            "action": self.action,
            "method": self.method,
            "fields": list(self.fields),
            "field_types": dict(self.field_types),
        }


@dataclass
class KatanaJsFile:
    """A discovered JavaScript file from Katana."""

    js_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url: str = ""
    source_page: str = ""
    endpoints_found: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "js_id": self.js_id,
            "url": self.url,
            "source_page": self.source_page,
            "endpoints_found": list(self.endpoints_found),
        }


@dataclass
class KatanaCrawlResult:
    """Result of a Katana crawl execution."""

    crawl_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    target: str = ""
    profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST
    status: KatanaStatus = KatanaStatus.STOPPED
    started_at: float = field(default_factory=time.monotonic)
    completed_at: Optional[float] = None
    endpoints: List[KatanaEndpoint] = field(default_factory=list)
    forms: List[KatanaForm] = field(default_factory=list)
    js_files: List[KatanaJsFile] = field(default_factory=list)
    urls_found: int = 0
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "crawl_id": self.crawl_id,
            "target": self.target,
            "profile": self.profile.value,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "endpoint_count": len(self.endpoints),
            "form_count": len(self.forms),
            "js_file_count": len(self.js_files),
            "urls_found": self.urls_found,
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }

    def endpoint_summary(self) -> Dict[str, int]:
        methods = {}
        for ep in self.endpoints:
            methods[ep.method] = methods.get(ep.method, 0) + 1
        methods["total"] = len(self.endpoints)
        return methods


# ---------------------------------------------------------------------------
# Katana installation detector
# ---------------------------------------------------------------------------

class KatanaInstallationDetector:
    """Detect Katana installation on the system."""

    KATANA_BINARY_NAMES = ["katana", "katana.exe"]

    def __init__(self, config: Optional[KatanaConfig] = None):
        self.config = config or KatanaConfig()

    def detect(self) -> Tuple[bool, str, str]:
        """Detect Katana. Returns (found, path, version)."""
        # 1. Check configured path
        if self.config.katana_path and os.path.exists(self.config.katana_path):
            version = self._get_version(self.config.katana_path)
            return True, self.config.katana_path, version

        # 2. Check PATH
        for name in self.KATANA_BINARY_NAMES:
            path = shutil.which(name)
            if path:
                version = self._get_version(path)
                return True, path, version

        # 3. Check common paths
        common_paths = [
            os.path.join(os.path.expanduser("~"), "go", "bin", "katana"),
            "/usr/local/bin/katana",
            "/usr/bin/katana",
            "C:\\tools\\katana\\katana.exe",
        ]
        for p in common_paths:
            if os.path.exists(p):
                version = self._get_version(p)
                return True, p, version

        return False, "", ""

    def _get_version(self, path: str) -> str:
        """Get Katana version."""
        try:
            result = subprocess.run(
                [path, "-version"],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
            for line in output.split("\n"):
                if "version" in line.lower() or "katana" in line.lower():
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
# Katana adapter
# ---------------------------------------------------------------------------

class KatanaAdapter:
    """Adapter for Katana. Hides Katana-specific details from the rest of Enumerator."""

    def __init__(self, config: Optional[KatanaConfig] = None,
                 secret_manager: Any = None, audit_logger: Any = None):
        self.config = config or KatanaConfig()
        self.secret_manager = secret_manager
        self.audit_logger = audit_logger
        self._status = KatanaStatus.NOT_INSTALLED
        self._lock = threading.RLock()
        self._detector = KatanaInstallationDetector(self.config)

        # detect installation
        found, path, version = self._detector.detect()
        if found:
            self._status = KatanaStatus.INSTALLED
            self.config.katana_path = path
            self._version = version
        else:
            self._status = KatanaStatus.NOT_INSTALLED
            self._version = ""

    @property
    def status(self) -> KatanaStatus:
        with self._lock:
            return self._status

    @property
    def version(self) -> str:
        return getattr(self, "_version", "")

    @property
    def is_installed(self) -> bool:
        return self._status not in (KatanaStatus.NOT_INSTALLED, KatanaStatus.ERROR)

    def get_info(self) -> Dict[str, Any]:
        return {
            "engine_id": "katana",
            "name": "ProjectDiscovery Katana",
            "type": "external_engine",
            "category": "web_discovery",
            "status": self._status.value,
            "version": self.version,
            "installed": self.is_installed,
            "capabilities": [
                "crawling", "endpoint_discovery", "javascript_analysis",
                "form_discovery", "url_collection", "api_discovery",
            ],
            "config": self.config.to_dict(),
        }

    # -- execution --

    def run_crawl(self, targets: List[str], profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST,
                  context: Optional[Dict[str, Any]] = None) -> KatanaCrawlResult:
        """Run a Katana crawl against targets. Returns crawl result."""
        context = context or {}
        result = KatanaCrawlResult(target=", ".join(targets), profile=profile)

        if not self.is_installed:
            result.status = KatanaStatus.ERROR
            result.errors.append("Katana is not installed")
            return result

        result.status = KatanaStatus.RUNNING

        try:
            cmd = [self.config.katana_path]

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

            # JSON output
            if self.config.json_output:
                cmd.append("-json")

            # depth
            cmd.extend(["-depth", str(self.config.depth)])

            # concurrency
            cmd.extend(["-c", str(self.config.concurrency)])

            # rate limit
            cmd.extend(["-rl", str(self.config.rate_limit)])

            # delay
            if self.config.delay > 0:
                cmd.extend(["-delay", str(self.config.delay)])

            # JS crawl
            if self.config.js_crawl:
                cmd.append("-js-crawl")

            # form extraction
            if self.config.form_extraction:
                cmd.append("-form-extraction")

            # headless
            if self.config.headless:
                cmd.append("-headless")

            # scope
            if self.config.scope:
                cmd.extend(["-scope", ",".join(self.config.scope)])

            # exclude
            if self.config.exclude:
                cmd.extend(["-exclude", ",".join(self.config.exclude)])

            # headers
            for key, val in self.config.headers.items():
                cmd.extend(["-H", f"{key}: {val}"])

            # cookies
            if self.config.cookies:
                cmd.extend(["-cookie", self.config.cookies])

            # profile-based adjustments
            if profile == KatanaCrawlProfile.FAST:
                if self.config.depth > 2:
                    cmd.extend(["-depth", "2"])
            elif profile == KatanaCrawlProfile.DEEP:
                cmd.extend(["-depth", str(max(self.config.depth, 5))])
                cmd.append("-js-crawl")
                cmd.append("-form-extraction")
            elif profile == KatanaCrawlProfile.API:
                cmd.extend(["-depth", str(self.config.depth)])
                cmd.append("-js-crawl")

            # timeout
            cmd.extend(["-timeout", str(self.config.timeout)])

            # execute
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.config.timeout + 30,
            )

            # parse output
            self._parse_output(proc.stdout, result)
            result.urls_found = len(result.endpoints)

            if proc.returncode != 0 and proc.stderr:
                result.errors.append(proc.stderr[:500])

            result.status = KatanaStatus.STOPPED
            result.completed_at = time.monotonic()

        except subprocess.TimeoutExpired:
            result.status = KatanaStatus.ERROR
            result.errors.append(f"crawl timed out after {self.config.timeout}s")
            result.completed_at = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            result.status = KatanaStatus.ERROR
            result.errors.append(str(exc))
            result.completed_at = time.monotonic()
            logger.error("Katana crawl failed: %s", exc)

        if self.audit_logger:
            self.audit_logger.log("katana_crawl_completed", resource=", ".join(targets),
                                  details={"profile": profile.value, "endpoints": len(result.endpoints)})

        return result

    def _parse_output(self, output: str, result: KatanaCrawlResult) -> None:
        """Parse Katana JSON output."""
        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                self._parse_json_result(data, result)
            except json.JSONDecodeError:
                # try plain URL
                if line.startswith("http://") or line.startswith("https://"):
                    ep = KatanaEndpoint(url=line, method="GET")
                    self._enrich_endpoint(ep)
                    result.endpoints.append(ep)
                continue

    def _parse_json_result(self, data: Dict[str, Any], result: KatanaCrawlResult) -> None:
        """Parse a single JSON result from Katana."""
        try:
            # Katana outputs objects with various fields
            url = data.get("request", {}).get("endpoint", "") or data.get("url", "") or data.get("endpoint", "")
            if not url:
                url = data.get("matched", "") or data.get("source", "")

            method = data.get("request", {}).get("method", "GET") or data.get("method", "GET")

            ep = KatanaEndpoint(
                url=url,
                method=method.upper() if method else "GET",
            )
            self._enrich_endpoint(ep)

            # parameters from request
            req_data = data.get("request", {})
            if isinstance(req_data, dict):
                ep.parameters = req_data.get("params", []) or []
                if isinstance(ep.parameters, str):
                    ep.parameters = [ep.parameters]

            # status code
            resp_data = data.get("response", {})
            if isinstance(resp_data, dict):
                ep.status_code = resp_data.get("status_code", 0) or resp_data.get("status", 0)
                ep.content_type = resp_data.get("content_type", "") or resp_data.get("headers", {}).get("content-type", "")
                ep.content_length = resp_data.get("content_length", 0) or 0

            # tags
            ep.tags = data.get("tags", []) or []

            # JS files
            js_files = data.get("js", []) or data.get("javascript", []) or []
            if js_files:
                ep.js_files = js_files if isinstance(js_files, list) else [js_files]

            # forms
            forms = data.get("forms", []) or []
            if forms:
                ep.forms = forms if isinstance(forms, list) else [forms]
                for form in ep.forms:
                    if isinstance(form, dict):
                        kf = KatanaForm(
                            url=ep.url,
                            action=form.get("action", ep.url),
                            method=form.get("method", "POST").upper(),
                            fields=form.get("inputs", []) or form.get("fields", []),
                        )
                        result.forms.append(kf)

            # endpoints found in JS
            js_endpoints = data.get("js_endpoints", []) or data.get("endpoints", []) or []
            if js_endpoints:
                for je in js_endpoints:
                    if isinstance(je, str):
                        jf = KatanaJsFile(url=je, source_page=ep.url, endpoints_found=[je])
                        result.js_files.append(jf)

            result.endpoints.append(ep)

            # deduplicate forms
            # (handled by normalizer)

        except Exception as exc:  # noqa: BLE001
            logger.error("failed to parse Katana result: %s", exc)

    def _enrich_endpoint(self, ep: KatanaEndpoint) -> None:
        """Enrich endpoint with parsed URL components."""
        try:
            parsed = urlparse(ep.url)
            ep.scheme = parsed.scheme or "https"
            ep.host = parsed.hostname or ""
            ep.path = parsed.path or "/"
            # query params
            if parsed.query:
                qs = parse_qs(parsed.query)
                ep.query_params = {k: v[0] if v else "" for k, v in qs.items()}
                ep.parameters = list(qs.keys())
        except Exception:  # noqa: BLE001
            pass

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
        return True, f"Katana {self.version}"


# ---------------------------------------------------------------------------
# Katana endpoint normalizer
# ---------------------------------------------------------------------------

class KatanaEndpointNormalizer:
    """Normalize Katana crawl results into Enumerator endpoint intelligence."""

    def __init__(self):
        self._normalization_count = 0
        self._seen_urls: Set[str] = set()

    def normalize_endpoint(self, endpoint: KatanaEndpoint, crawl_result: KatanaCrawlResult) -> Dict[str, Any]:
        """Normalize a Katana endpoint into an endpoint intelligence dict."""
        self._normalization_count += 1

        # determine if API endpoint
        is_api = self._is_api_endpoint(endpoint)

        # build endpoint intelligence
        return {
            "endpoint_id": endpoint.endpoint_id,
            "url": endpoint.url,
            "path": endpoint.path,
            "method": endpoint.method,
            "host": endpoint.host,
            "scheme": endpoint.scheme,
            "parameters": list(endpoint.parameters),
            "query_params": dict(endpoint.query_params),
            "status_code": endpoint.status_code,
            "content_type": endpoint.content_type,
            "is_api": is_api,
            "source_engine": "katana",
            "crawl_id": crawl_result.crawl_id,
            "target": crawl_result.target,
            "tags": list(endpoint.tags),
            "js_files": list(endpoint.js_files),
            "forms": list(endpoint.forms),
            "metadata": dict(endpoint.metadata),
        }

    def normalize_crawl(self, crawl_result: KatanaCrawlResult) -> List[Dict[str, Any]]:
        """Normalize all endpoints in a crawl result. Deduplicates by URL."""
        normalized = []
        seen = set()
        for ep in crawl_result.endpoints:
            key = f"{ep.method}:{ep.url}"
            if key in seen:
                continue
            seen.add(key)
            normalized.append(self.normalize_endpoint(ep, crawl_result))
        return normalized

    def normalize_forms(self, crawl_result: KatanaCrawlResult) -> List[Dict[str, Any]]:
        """Normalize discovered forms."""
        forms = []
        for form in crawl_result.forms:
            forms.append({
                "form_id": form.form_id,
                "url": form.url,
                "action": form.action,
                "method": form.method,
                "fields": list(form.fields),
                "field_types": dict(form.field_types),
                "source_engine": "katana",
                "crawl_id": crawl_result.crawl_id,
            })
        return forms

    def normalize_js_files(self, crawl_result: KatanaCrawlResult) -> List[Dict[str, Any]]:
        """Normalize discovered JavaScript files."""
        js_files = []
        for jf in crawl_result.js_files:
            js_files.append({
                "js_id": jf.js_id,
                "url": jf.url,
                "source_page": jf.source_page,
                "endpoints_found": list(jf.endpoints_found),
                "source_engine": "katana",
                "crawl_id": crawl_result.crawl_id,
            })
        return js_files

    def get_unique_urls(self, crawl_result: KatanaCrawlResult) -> List[str]:
        """Get unique URLs from crawl result."""
        urls = set()
        for ep in crawl_result.endpoints:
            urls.add(ep.url)
        return sorted(urls)

    def get_api_endpoints(self, crawl_result: KatanaCrawlResult) -> List[Dict[str, Any]]:
        """Get only API endpoints from crawl result."""
        normalized = self.normalize_crawl(crawl_result)
        return [ep for ep in normalized if ep.get("is_api")]

    def _is_api_endpoint(self, endpoint: KatanaEndpoint) -> bool:
        """Determine if an endpoint is an API endpoint."""
        path = endpoint.path.lower()
        api_indicators = ["/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/",
                         "/json", ".json", "/swagger", "/openapi"]
        for indicator in api_indicators:
            if indicator in path:
                return True
        # check content type
        if "json" in endpoint.content_type.lower():
            return True
        # check if path has no file extension and has params
        if endpoint.parameters and "." not in path.split("/")[-1]:
            return True
        return False

    def get_stats(self) -> Dict[str, Any]:
        return {"normalized_count": self._normalization_count}


# ---------------------------------------------------------------------------
# Katana workflow integration
# ---------------------------------------------------------------------------

class KatanaWorkflowIntegration:
    """Integrate Katana into the workflow engine."""

    def __init__(self, adapter: KatanaAdapter, normalizer: Optional[KatanaEndpointNormalizer] = None):
        self.adapter = adapter
        self.normalizer = normalizer or KatanaEndpointNormalizer()

    def create_katana_task(self, targets: List[str],
                           profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST,
                           parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Create a workflow task definition for Katana."""
        params = parameters or {}
        params["targets"] = targets
        params["profile"] = profile.value
        return {
            "name": f"Katana {profile.value.title()} Crawl",
            "task_type": "katana_crawl",
            "engine_id": "katana",
            "action": f"katana_{profile.value}_crawl",
            "parameters": params,
            "engine": "katana",
        }

    def execute_katana_task(self, targets: List[str],
                            profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST,
                            context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a Katana crawl task. Returns result dict for workflow."""
        context = context or {}
        crawl_result = self.adapter.run_crawl(targets, profile=profile, context=context)
        normalized_endpoints = self.normalizer.normalize_crawl(crawl_result)
        forms = self.normalizer.normalize_forms(crawl_result)
        js_files = self.normalizer.normalize_js_files(crawl_result)
        unique_urls = self.normalizer.get_unique_urls(crawl_result)
        api_endpoints = self.normalizer.get_api_endpoints(crawl_result)

        return {
            "status": "ok" if crawl_result.status not in (KatanaStatus.ERROR,) else "error",
            "crawl_id": crawl_result.crawl_id,
            "targets": targets,
            "profile": profile.value,
            "endpoint_count": len(crawl_result.endpoints),
            "unique_urls": len(unique_urls),
            "form_count": len(crawl_result.forms),
            "js_file_count": len(crawl_result.js_files),
            "api_endpoint_count": len(api_endpoints),
            "normalized_endpoints": normalized_endpoints,
            "forms": forms,
            "js_files": js_files,
            "unique_urls_list": unique_urls,
            "api_endpoints": api_endpoints,
            "errors": crawl_result.errors,
            "endpoint_summary": crawl_result.endpoint_summary(),
        }

    def get_katana_stage(self, targets: List[str],
                         profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST) -> Dict[str, Any]:
        """Create a workflow stage with Katana tasks."""
        return {
            "name": "Katana Crawl",
            "description": "Katana web crawling and endpoint discovery",
            "tasks": [self.create_katana_task(targets, profile)],
            "parallel": False,
        }

    def feed_zap(self, crawl_result: KatanaCrawlResult) -> List[str]:
        """Extract URLs to feed into ZAP."""
        return self.normalizer.get_unique_urls(crawl_result)

    def feed_nuclei(self, crawl_result: KatanaCrawlResult) -> List[str]:
        """Extract URLs to feed into Nuclei."""
        return self.normalizer.get_unique_urls(crawl_result)

    def feed_endpoints(self, crawl_result: KatanaCrawlResult) -> List[Dict[str, Any]]:
        """Extract normalized endpoints for intelligence layer."""
        return self.normalizer.normalize_crawl(crawl_result)


# ---------------------------------------------------------------------------
# Katana execution worker
# ---------------------------------------------------------------------------

class KatanaWorker:
    """Worker for executing Katana crawls through the worker system."""

    def __init__(self, worker_id: str, adapter: KatanaAdapter,
                 normalizer: Optional[KatanaEndpointNormalizer] = None):
        self.worker_id = worker_id
        self.adapter = adapter
        self.normalizer = normalizer or KatanaEndpointNormalizer()
        self._processed = 0
        self._errors = 0
        self._lock = threading.RLock()

    def execute(self, targets: List[str],
                profile: KatanaCrawlProfile = KatanaCrawlProfile.FAST,
                context: Optional[Dict[str, Any]] = None) -> KatanaCrawlResult:
        """Execute a Katana crawl."""
        with self._lock:
            self._processed += 1
        try:
            result = self.adapter.run_crawl(targets, profile=profile, context=context or {})
            return result
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._errors += 1
            logger.error("Katana worker %s error: %s", self.worker_id, exc)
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

def create_katana_config(**kwargs) -> KatanaConfig:
    return KatanaConfig(**kwargs)


def create_katana_adapter(config: Optional[KatanaConfig] = None, **kwargs) -> KatanaAdapter:
    return KatanaAdapter(config=config, **kwargs)


def create_katana_normalizer() -> KatanaEndpointNormalizer:
    return KatanaEndpointNormalizer()


def create_katana_workflow_integration(adapter: KatanaAdapter) -> KatanaWorkflowIntegration:
    return KatanaWorkflowIntegration(adapter=adapter)


def create_katana_worker(worker_id: str, adapter: KatanaAdapter) -> KatanaWorker:
    return KatanaWorker(worker_id=worker_id, adapter=adapter)


__all__ = [
    "KatanaCrawlProfile", "KatanaStatus", "KatanaMethod",
    "KatanaConfig", "KatanaEndpoint", "KatanaForm", "KatanaJsFile", "KatanaCrawlResult",
    "KatanaInstallationDetector", "KatanaAdapter",
    "KatanaEndpointNormalizer", "KatanaWorkflowIntegration", "KatanaWorker",
    "create_katana_config", "create_katana_adapter", "create_katana_normalizer",
    "create_katana_workflow_integration", "create_katana_worker",
]
