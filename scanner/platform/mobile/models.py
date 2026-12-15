from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class IntentFilter:
    actions: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)
    data: list[dict] = field(default_factory=list)


@dataclass
class Component:
    kind: str
    name: str
    exported: bool | None = None
    exported_explicit: bool = False
    permission: str = ""
    enabled: bool = True
    grant_uri_permissions: bool = False
    authorities: str = ""
    read_permission: str = ""
    write_permission: str = ""
    path_permissions: str = ""
    intent_filters: list[IntentFilter] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Permission:
    name: str
    max_sdk_version: int | None = None
    uses_permission_sdk_23: bool = False
    protection: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CertificateInfo:
    sha256: str = ""
    sha1: str = ""
    subject: str = ""
    issuer: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    scheme: str = ""
    signature_algorithm: str = ""
    key_algorithm: str = ""
    key_size: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SdkInfo:
    name: str
    category: str = ""
    version: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class EndpointCandidate:
    url: str
    host: str = ""
    path: str = ""
    scheme: str = ""
    source: str = ""
    kind: str = "endpoint"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class SecretCandidate:
    kind: str
    redacted: str = ""
    source: str = ""
    confidence: int = 50

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class MobileApp:
    package_name: str = ""
    version_name: str = ""
    version_code: int | str = ""
    min_sdk: int | str = ""
    target_sdk: int | str = ""
    compile_sdk: int | str = ""
    label: str = ""
    debuggable: bool = False
    allow_backup: bool = False
    uses_cleartext_traffic: bool | None = None
    network_security_config: str = ""
    extract_native_libs: bool | None = None
    request_legacy_storage: bool = False
    test_only: bool = False
    has_code: bool | None = None
    sha256: str = ""
    size_bytes: int = 0
    source_path: str = ""
    platform: str = "android"
    permissions: list[Permission] = field(default_factory=list)
    components: list[Component] = field(default_factory=list)
    certificates: list[CertificateInfo] = field(default_factory=list)
    sdks: list[SdkInfo] = field(default_factory=list)
    endpoints: list[EndpointCandidate] = field(default_factory=list)
    secrets: list[SecretCandidate] = field(default_factory=list)
    hosts: list[str] = field(default_factory=list)
    deep_links: list[str] = field(default_factory=list)
    features: list[str] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)
    queries_hosts: list[str] = field(default_factory=list)
    dex_files: list[str] = field(default_factory=list)
    native_libraries: list[str] = field(default_factory=list)
    assets: list[str] = field(default_factory=list)
    manifest: dict = field(default_factory=dict)
    parse_warnings: list[str] = field(default_factory=list)
    # Structural analysis (DEX / native / netsec), filled by inspectors.
    classes: list[str] = field(default_factory=list)
    dex_method_count: int = 0
    dex_type_count: int = 0
    native_methods: list[str] = field(default_factory=list)
    ipc_classes: dict[str, str] = field(default_factory=dict)
    native_libraries_detail: list[dict] = field(default_factory=list)
    network_security: dict = field(default_factory=dict)
    risk_score: int | None = None
    risk_band: str = ""
    framework: str = ""
    source_files: list[str] = field(default_factory=list)
    dex_api_usage: dict = field(default_factory=dict)
    service_configs: list[dict] = field(default_factory=list)
    hybrid_config: dict = field(default_factory=dict)
    packer_info: dict = field(default_factory=dict)
    signing_health: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        data = asdict(self)
        return data

    @property
    def exported_components(self) -> list[Component]:
        return [c for c in self.components if c.exported]
