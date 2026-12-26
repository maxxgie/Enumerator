"""Pydantic config validation — fail fast at startup with aggregated errors."""

from __future__ import annotations

from datetime import UTC
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

from ..version import USER_AGENT

VALID_CONFIDENCE = {"high", "medium", "low"}
VALID_SPEED = {"fast", "normal", "deep"}


class Settings(BaseModel):
    concurrency: int = Field(50, ge=1, le=10000)
    per_request_delay: float = Field(0.0, ge=0.0)
    http_timeout: float = Field(10.0, gt=0.0)
    dns_timeout: float = Field(5.0, gt=0.0)
    dns_retries: int = Field(2, ge=0)
    retry_backoff_base: float = Field(0.5, ge=0.0)
    max_retry_after: float = Field(120.0, gt=0.0)
    resume: bool = True
    passive_only: bool = False
    verify_ssl: bool = True
    user_agent: str = USER_AGENT
    wordlist_file: str | None = None
    report_dir: str = "reports"
    audit_log: str = "reports/audit.jsonl"
    speed: str = "normal"
    proxy: str | None = None
    checkpoint_every: int = Field(25, ge=1)
    max_retries_per_host: int = Field(3, ge=0)
    # Phase 3
    enable_tls: bool = True
    enable_risk: bool = True
    enable_assets: bool = True
    enable_monitor: bool = False
    enable_notify: bool = False
    recursive: bool = False
    enable_screenshots: bool = False
    # Phase 9 depth
    enable_dns_deep: bool = False
    enable_san_promotion: bool = True
    verify_paths: list[str] = Field(default_factory=lambda: ["/"])
    verify_http_fallback: bool = True
    verify_max_body: int = Field(65536, ge=1024)
    # Phase 10 hardening
    enable_accuracy: bool = True
    accuracy_second_pass: bool = False
    enable_bulk_persist: bool = True
    enable_wal: bool = True
    rate_limit_global: float = Field(20.0, ge=0.0)
    rate_limit_per_host: float = Field(5.0, ge=0.0)
    circuit_threshold: int = Field(5, ge=1)
    circuit_cooldown: float = Field(30.0, ge=0.0)
    proxies: list[str] = Field(default_factory=list)
    egress_guard: bool = True
    allow_private: bool = False
    network_enabled: bool = True
    network_timeout: float = Field(3.0, gt=0.0)
    network_max_hosts: int = Field(5, ge=1)
    network_max_ports: int = Field(50, ge=1)
    network_ports: list[int] = Field(default_factory=lambda: [
        21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
        1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443,
    ])
    udp_enabled: bool = False
    network_udp_ports: list[int] = Field(default_factory=lambda: [53, 123, 161])
    email_enabled: bool = True
    email_timeout: float = Field(5.0, gt=0.0)
    email_dns_timeout: float = Field(3.0, gt=0.0)
    email_dkim_selectors: list[str] = Field(default_factory=lambda: [
        "google", "selector1", "selector2", "facebook", "default",
    ])
    email_collect_subdomains: bool = False
    email_max_domains: int = Field(50, ge=1)
    email_concurrency: int = Field(8, ge=1)
    web_intel_enabled: bool = True
    web_intel_timeout: float = Field(10.0, gt=0.0)
    web_intel_max_sitemap_urls: int = Field(500, ge=1)
    web_intel_fetch_favicon: bool = True
    crawl_enabled: bool = True
    crawl_max_pages: int = Field(100, ge=1)
    crawl_max_depth: int = Field(3, ge=0)
    crawl_max_hosts: int = Field(10, ge=1)
    crawl_concurrency: int = Field(10, ge=1)
    crawl_timeout: float = Field(15.0, gt=0.0)
    crawl_respect_robots: bool = True
    crawl_render_js: bool = False
    crawl_queue: str = "crawler"
    crawl_retention_days: int | None = None
    crawl_max_pending: int = Field(1000, ge=1)
    js_max_file_bytes: int = Field(2097152, ge=1024)
    js_follow_source_maps: bool = True
    js_encrypted_blob: bool = False
    recon_port_scan: bool = False
    recon_mode: str = "passive"
    recon_rate: float = Field(10.0, ge=0.0)
    recon_top_ports: int = Field(20, ge=1, le=65535)
    recon_enrich: bool = True
    recon_disabled_sources: list[str] = Field(default_factory=list)
    recon_enabled_sources: list[str] = Field(default_factory=list)
    # Phase 11 production validation
    require_authorization: bool = True
    enable_validation: bool = True
    validation_repeats: int = Field(2, ge=1)
    shard_count: int = Field(1, ge=1)
    shard_index: int = Field(0, ge=0)
    require_api_key: bool = True
    per_scan_dirs: bool = True
    auto_claim: bool = False
    progress_step: float = Field(1.0, ge=0.1)
    host_limit: int | None = None
    retention_days: int | None = None
    auto_register: bool = False
    notify: dict = Field(default_factory=dict)
    # Permutation engine settings
    enable_permutations: bool = True
    permutation_tech: list[str] = Field(default_factory=lambda: ["altdns", "dnsgen"])
    permutation_wordlist: str | None = None
    permutation_max_perms: int = Field(50000, ge=1)
    # Passive DNS API keys and settings
    securitytrails_key: str | None = None
    censys_id: str | None = None
    censys_secret: str | None = None
    farsight_key: str | None = None
    dnsdb_key: str | None = None
    virustotal_key: str | None = None
    passivetotal_key: str | None = None
    passivetotal_user: str | None = None
    passive_dns_enabled_sources: list[str] | None = None
    passive_dns_disabled_sources: list[str] | None = None
    passive_dns_rate_limit: float = Field(10.0, ge=0.0)
    passive_dns_timeout: float = Field(30.0, gt=0.0)
    passive_dns_max_results: int = Field(5000, ge=1)
    # SSL Certificate Transparency settings
    ssl_ct_logs: list[str] | None = None
    ssl_enabled_sources: list[str] | None = None
    ssl_disabled_sources: list[str] | None = None
    ssl_timeout: float = Field(30.0, gt=0.0)
    ssl_max_certificates: int = Field(10000, ge=1)
    ssl_verify_merkle: bool = True
    ssl_include_expired: bool = True
    ssl_include_precursors: bool = True
    ssl_rate_limit: float = Field(20.0, ge=0.0)

    # Cloud Asset Enumeration settings
    aws_access_key: str | None = None
    aws_secret_key: str | None = None
    aws_region: str = "us-east-1"
    gcp_project: str | None = None
    gcp_credentials: str | None = None
    azure_subscription_id: str | None = None
    azure_tenant_id: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: str | None = None
    cloud_enabled_providers: list[str] | None = None
    cloud_disabled_providers: list[str] | None = None
    cloud_timeout: float = Field(30.0, gt=0.0)
    cloud_rate_limit: float = Field(10.0, ge=0.0)
    cloud_max_buckets: int = Field(5000, ge=1)
    cloud_check_permissions: bool = True
    cloud_wordlist: str | None = None
    # Passive URL sources + AI assistant (consumed via the settings dict by
    # platform.intel.passive_sources / platform.ai; editable in Settings).
    urlscan_api_key: str | None = None
    ai_enabled: bool = True
    ai_api_key: str | None = None
    ai_model: str = "gpt-4o-mini"
    ai_endpoint: str | None = None
    # Automation schedule retries
    auto_schedule_max_retries: int = Field(0, ge=0, le=10)
    auto_schedule_retry_backoff_seconds: float = Field(5.0, ge=0.0)
    auto_schedule_notify_on_failure: bool = False
    # Assessment Execution Kernel (AEK)
    execution_kernel: bool = True
    execution_max_parallel_network: int = Field(32, ge=1, le=1000)
    execution_max_parallel_browser: int = Field(2, ge=1, le=100)
    execution_max_parallel_cpu: int = Field(4, ge=1, le=1000)
    execution_lease_seconds: int = Field(120, ge=10)
    # Concurrency limits (configurable)
    concurrency_limit: int = Field(1, ge=1, le=1000)
    per_engine_limits: dict[str, int] = Field(default_factory=dict)
    reasoning_mode: str = "observe"  # observe | approve | auto
    reasoning_min_confidence: float = Field(0.7, ge=0.0, le=1.0)
    reasoning_daily_active_probe_budget: int = Field(0, ge=0)
    reasoning_max_cycle_nodes: int = Field(50, ge=1)
    # Canonical asset/evidence graph (schema v41): project legacy stores into
    # graph_nodes/graph_edges on AEK completion when enabled.
    canonical_graph_sync: bool = True

    @field_validator("speed")
    @classmethod
    def _speed(cls, v: str) -> str:
        if v not in VALID_SPEED:
            raise ValueError(f"speed must be one of {sorted(VALID_SPEED)}")
        return v

    @field_validator("reasoning_mode")
    @classmethod
    def _reasoning_mode(cls, v: str) -> str:
        if v not in ("observe", "approve", "auto"):
            raise ValueError("reasoning_mode must be one of ['approve', 'auto', 'observe']")
        return v

    def get(self, key: str, default=None):
        return getattr(self, key, default)

    def __getitem__(self, key: str):
        return getattr(self, key)


class ScopeConfig(BaseModel):
    allow: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)


class Fingerprint(BaseModel):
    service: str
    cname_pattern: str
    fingerprint: str
    http_status: int | None = None
    confidence: str = "low"
    body_hash: str | None = None
    header_contains: str | None = None
    redirect_chain: str | None = None

    @field_validator("confidence")
    @classmethod
    def _conf(cls, v: str) -> str:
        if v not in VALID_CONFIDENCE:
            raise ValueError(f"confidence must be one of {sorted(VALID_CONFIDENCE)}")
        return v


class AuthorizationConfig(BaseModel):
    program: str = "unspecified"
    roots: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=lambda: ["scan"])
    expires: str | None = None
    max_depth: int = Field(5, ge=1)


class ApiConfig(BaseModel):
    max_requests: int = Field(20, ge=1, le=1000)
    allow_destructive: bool = False
    request_delay: float = Field(0.05, ge=0.0)
    graphql_introspection: bool = False
    max_body: int = Field(65536, ge=1024)


class AccessConfig(BaseModel):
    require_two_profiles: bool = True
    request_delay: float = Field(0.05, ge=0.0)
    max_requests: int = Field(20, ge=1, le=1000)
    max_body: int = Field(65536, ge=1024)


class AuthSecurityConfig(BaseModel):
    max_flows: int = Field(20, ge=1, le=1000)
    jwt_verify_signature: bool = True
    request_delay: float = Field(0.05, ge=0.0)
    max_body: int = Field(65536, ge=1024)


class VulnConfig(BaseModel):
    payload_level: str = "safe"
    max_requests: int = Field(20, ge=1, le=1000)
    request_delay: float = Field(0.05, ge=0.0)
    allow_private: bool = False
    collaborator_domain: str = ""
    max_body: int = Field(65536, ge=1024)


class BrowserConfig(BaseModel):
    headless: bool = True
    timeout_ms: int = Field(30000, ge=1000, le=600000)
    slow_mo: int = Field(0, ge=0, le=10000)
    allow_private: bool = False
    secret_dir: str = ""
    screenshot_dir: str = "reports/browser"


class ValidationConfig(BaseModel):
    max_attempts: int = Field(3, ge=1, le=50)
    require_negative_control: bool = True
    threshold: float = Field(60.0, ge=0.0, le=100.0)
    request_delay: float = Field(0.05, ge=0.0)
    allow_private: bool = False
    max_body: int = Field(65536, ge=1024)


class EvidenceConfig(BaseModel):
    max_bytes: int = Field(104857600, ge=1024)
    encrypt: bool = True
    dir: str = "reports/evidence"


class ReportConfig(BaseModel):
    default_format: str = "md"
    include_evidence: bool = True
    include_vrt: bool = True
    dir: str = "reports/findings"
    template: str = "bugcrowd"


class TechConfig(BaseModel):
    strict_version: bool = False
    min_confidence: int = Field(30, ge=0, le=100)


class KBConfig(BaseModel):
    encrypt: bool = True
    dir: str = "reports/kb"


class DashboardConfig(BaseModel):
    page_size: int = Field(50, ge=1, le=1000)
    severity_weight: dict[str, int] = Field(
        default_factory=lambda: {"critical": 40, "high": 25, "medium": 10,
                                 "low": 3, "informational": 0})
    criticality_weight: int = Field(5, ge=0)
    exposure_weight: int = Field(8, ge=0)


class UpdateConfig(BaseModel):
    """Manual update behaviour. Updates are never applied automatically:
    ``check-update``/``update`` are explicit user actions, and the optional
    background notice only *reports* availability when ``auto_check`` is on.
    """

    enabled: bool = True
    auto_check: bool = False
    provider: str = "github"
    channel: str = "stable"
    repository: str = "maxxgie/Enumerator"
    manifest_url: str | None = None
    manifest_public_key: str | None = None
    timeout_seconds: float = Field(30.0, gt=0.0)
    retries: int = Field(2, ge=0, le=10)
    allow_downgrade: bool = False
    # Require a valid detached signature over the manifest when a public
    # key is configured; unsigned release manifests are rejected unless
    # this is explicitly relaxed for a self-hosted/private channel.
    require_signature: bool = True


class Config(BaseModel):
    settings: Settings = Field(default_factory=Settings)  # type: ignore[arg-type]
    scope: ScopeConfig = Field(default_factory=ScopeConfig)  # type: ignore[arg-type]
    authorization: AuthorizationConfig = Field(default_factory=AuthorizationConfig)  # type: ignore[arg-type]
    api: ApiConfig = Field(default_factory=ApiConfig)  # type: ignore[arg-type]
    access: AccessConfig = Field(default_factory=AccessConfig)  # type: ignore[arg-type]
    auth_security: AuthSecurityConfig = Field(default_factory=AuthSecurityConfig)  # type: ignore[arg-type]
    vuln: VulnConfig = Field(default_factory=VulnConfig)  # type: ignore[arg-type]
    browser: BrowserConfig = Field(default_factory=BrowserConfig)  # type: ignore[arg-type]
    validation: ValidationConfig = Field(default_factory=ValidationConfig)  # type: ignore[arg-type]
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)  # type: ignore[arg-type]
    report: ReportConfig = Field(default_factory=ReportConfig)  # type: ignore[arg-type]
    tech: TechConfig = Field(default_factory=TechConfig)  # type: ignore[arg-type]
    kb: KBConfig = Field(default_factory=KBConfig)  # type: ignore[arg-type]
    dashboard: DashboardConfig = Field(default_factory=DashboardConfig)  # type: ignore[arg-type]
    update: UpdateConfig = Field(default_factory=UpdateConfig)  # type: ignore[arg-type]
    # Per-engine settings keyed by engine_id (GUI Engine Settings screen).
    engines: dict[str, dict[str, Any]] = Field(default_factory=dict)
    fingerprints: list[Fingerprint] = Field(default_factory=list)


def _deep_merge(base: dict, override: dict) -> dict:
    """Merge override into base without mutating either mapping."""
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | Path) -> Config:
    """Load and validate config; raise aggregated error before any network use.

    A config may set ``extends: relative/path.yaml`` to inherit a base file.
    Relative paths resolve from the child config's directory, and child values
    override base values recursively.
    """
    path = Path(path)
    data: Any = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(data, dict) and data.get("extends"):
        base_path = Path(str(data.pop("extends")))
        if not base_path.is_absolute():
            base_path = path.parent / base_path
        base = yaml.safe_load(base_path.read_text(encoding="utf-8")) or {}
        data = _deep_merge(base, data)
    return validate_config(data)


def validate_config(data: dict) -> Config:
    """Validate a raw config dict into a Config, aggregating all errors."""
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        msgs = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err["loc"])
            msgs.append(f"  - {loc}: {err['msg']}")
        raise ValueError("Invalid config:\n" + "\n".join(msgs)) from exc


# Named scan profiles layered on top of base settings.
SCAN_PROFILES: dict[str, dict] = {
    "fast": {"concurrency": 200, "per_request_delay": 0.0, "enable_tls": False,
             "enable_screenshots": False, "recursive": False},
    "normal": {"concurrency": 50, "per_request_delay": 0.0, "enable_tls": True,
               "enable_screenshots": False, "recursive": False},
    "deep": {"concurrency": 10, "per_request_delay": 0.5, "enable_tls": True,
             "enable_screenshots": True, "recursive": True},
}

# Environment profiles adjust passive-only + verification strictness.
ENVIRONMENT_PROFILES: dict[str, dict] = {
    "production": {"passive_only": False, "verify_ssl": True},
    "staging": {"passive_only": False, "verify_ssl": True},
    "passive-audit": {"passive_only": True, "verify_ssl": True},
}


def apply_profile(data: dict, profile: str, kind: str = "scan") -> dict:
    """Return a copy of ``data`` with a named scan/environment profile applied."""
    table = SCAN_PROFILES if kind == "scan" else ENVIRONMENT_PROFILES
    if profile not in table:
        raise ValueError(f"unknown {kind} profile {profile!r}; have {sorted(table)}")
    out = dict(data)
    settings = dict(out.get("settings", {}))
    settings.update(table[profile])
    out["settings"] = settings
    return out


def export_config(config: Config, path: str | Path) -> str:
    """Serialize a Config to YAML (round-trippable via load_config)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(config.model_dump(), sort_keys=False), encoding="utf-8")
    return str(p)


def backup_config(path: str | Path, dest: str | Path | None = None) -> str:
    """Copy a config file to a timestamped backup and return the backup path."""
    import shutil
    from datetime import datetime
    src = Path(path)
    if not dest:
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        dest = src.with_name(f"{src.stem}.bak_{stamp}{src.suffix}")
    shutil.copyfile(src, dest)
    return str(dest)


class ConfigVersionStore:
    """Versioned config history with restore (filesystem-backed, no deps)."""

    def __init__(self, config_path: str | Path,
                 versions_dir: str | Path | None = None):
        self.config_path = Path(config_path)
        self.versions_dir = Path(versions_dir) if versions_dir \
            else self.config_path.with_name(f"{self.config_path.stem}_versions")
        self.versions_dir.mkdir(parents=True, exist_ok=True)

    def save_version(self, label: str = "") -> str:
        from datetime import datetime
        stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)[:40]
        dest = self.versions_dir / f"{stamp}_{safe or 'version'}{self.config_path.suffix}"
        if self.config_path.exists():
            dest.write_text(self.config_path.read_text(encoding="utf-8"),
                            encoding="utf-8")
        return str(dest)

    def list_versions(self) -> list[dict]:
        out = []
        for p in sorted(self.versions_dir.glob(f"*{self.config_path.suffix}")):
            out.append({"name": p.name, "path": str(p),
                        "size": p.stat().st_size,
                        "modified": p.stat().st_mtime})
        return out

    def restore(self, version_name: str) -> str:
        src = self.versions_dir / version_name
        if not src.exists():
            raise FileNotFoundError(f"unknown config version: {version_name}")
        # Back up current before overwriting.
        if self.config_path.exists():
            backup_config(self.config_path)
        self.config_path.write_text(src.read_text(encoding="utf-8"),
                                    encoding="utf-8")
        return str(self.config_path)