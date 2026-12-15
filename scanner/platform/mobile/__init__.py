from __future__ import annotations

from .analysis import analyze
from .apk import extract_endpoints, inspect_apk, inspect_app
from .backup import BackupRulesInfo, scan_backup_rules
from .dex import DexInfo, classify_api, parse_dex
from .diff import diff_apps
from .dynamic import FRIDA_SCRIPTS, list_packages, pull_apk, run_frida, tool_status
from .engine import MODULE, MobileEngine
from .hybrid import scan_hybrid_configs
from .ios import inspect_ipa, inspect_macho
from .models import MobileApp
from .native import NativeLibInfo, fingerprint_versions, inspect_native
from .netsec import NetworkSecurityInfo, scan_network_security
from .packer import PACKER_MARKERS, detect_packer
from .permissions import PROTECTION_LEVELS, is_strong_guard, protection_level
from .reporting import to_cyclonedx, to_sarif
from .scoring import RiskScore, score_app
from .service_configs import scan_service_configs
from .signing import analyze_signing, cert_health, verify_pkcs7_in_archive, verify_v1_manifest
from .verify import check_aasa, check_assetlinks, verify_deep_link_hosts

__all__ = [
    "FRIDA_SCRIPTS",
    "MODULE",
    "PACKER_MARKERS",
    "PROTECTION_LEVELS",
    "BackupRulesInfo",
    "DexInfo",
    "MobileApp",
    "MobileEngine",
    "NativeLibInfo",
    "NetworkSecurityInfo",
    "RiskScore",
    "analyze",
    "analyze_signing",
    "cert_health",
    "check_aasa",
    "check_assetlinks",
    "classify_api",
    "detect_packer",
    "diff_apps",
    "extract_endpoints",
    "fingerprint_versions",
    "inspect_apk",
    "inspect_app",
    "inspect_ipa",
    "inspect_macho",
    "inspect_native",
    "is_strong_guard",
    "list_packages",
    "parse_dex",
    "protection_level",
    "pull_apk",
    "run_frida",
    "scan_backup_rules",
    "scan_hybrid_configs",
    "scan_network_security",
    "scan_service_configs",
    "score_app",
    "to_cyclonedx",
    "to_sarif",
    "tool_status",
    "verify_deep_link_hosts",
    "verify_pkcs7_in_archive",
    "verify_v1_manifest",
]
