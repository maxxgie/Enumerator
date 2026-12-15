from __future__ import annotations

from .analysis import analyze
from .apk import extract_endpoints, inspect_apk, inspect_app
from .dex import DexInfo, parse_dex
from .diff import diff_apps
from .dynamic import FRIDA_SCRIPTS, list_packages, pull_apk, run_frida, tool_status
from .engine import MODULE, MobileEngine
from .ios import inspect_ipa, inspect_macho
from .models import MobileApp
from .native import NativeLibInfo, inspect_native
from .netsec import NetworkSecurityInfo, scan_network_security
from .permissions import PROTECTION_LEVELS, is_strong_guard, protection_level
from .reporting import to_cyclonedx, to_sarif
from .scoring import RiskScore, score_app
from .verify import check_aasa, check_assetlinks, verify_deep_link_hosts

__all__ = [
    "FRIDA_SCRIPTS",
    "MODULE",
    "PROTECTION_LEVELS",
    "DexInfo",
    "MobileApp",
    "MobileEngine",
    "NativeLibInfo",
    "NetworkSecurityInfo",
    "RiskScore",
    "analyze",
    "check_aasa",
    "check_assetlinks",
    "diff_apps",
    "extract_endpoints",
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
    "scan_network_security",
    "score_app",
    "to_cyclonedx",
    "to_sarif",
    "tool_status",
    "verify_deep_link_hosts",
]
