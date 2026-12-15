from __future__ import annotations

import re
from dataclasses import dataclass

from .models import MobileApp
from .permissions import UNKNOWN, protection_level

MASVS_BY_CLASS: dict[str, tuple[str, ...]] = {
    "mobile-debuggable": ("MASVS-RESILIENCE-1",),
    "mobile-allow-backup": ("MASVS-STORAGE-2",),
    "mobile-cleartext-traffic": ("MASVS-NETWORK-1",),
    "mobile-cleartext-domain": ("MASVS-NETWORK-1",),
    "mobile-cleartext-endpoint": ("MASVS-NETWORK-1",),
    "mobile-old-target-sdk": ("MASVS-PLATFORM-2",),
    "mobile-old-min-sdk": ("MASVS-PLATFORM-2",),
    "mobile-legacy-storage": ("MASVS-STORAGE-1",),
    "mobile-exported-provider": ("MASVS-PLATFORM-1",),
    "mobile-exported-component": ("MASVS-PLATFORM-1",),
    "mobile-exported-component-weak-permission": ("MASVS-PLATFORM-1",),
    "mobile-exported-provider-grant-uri": ("MASVS-PLATFORM-1",),
    "mobile-dangerous-permission": ("MASVS-PLATFORM-2",),
    "mobile-privileged-permission": ("MASVS-PLATFORM-2",),
    "mobile-excessive-permissions": ("MASVS-PLATFORM-2",),
    "mobile-deep-link-web": ("MASVS-PLATFORM-1",),
    "mobile-deep-link-cleartext": ("MASVS-PLATFORM-1", "MASVS-NETWORK-1"),
    "mobile-deep-link-unclaimed": ("MASVS-PLATFORM-1",),
    "mobile-hardcoded-secret": ("MASVS-STORAGE-1", "MASVS-CRYPTO-2"),
    "mobile-insecure-webview": ("MASVS-PLATFORM-3",),
    "mobile-webview-debugging": ("MASVS-PLATFORM-3", "MASVS-RESILIENCE-1"),
    "mobile-weak-cryptography": ("MASVS-CRYPTO-1",),
    "mobile-weak-hash": ("MASVS-CRYPTO-1",),
    "mobile-insecure-random": ("MASVS-CRYPTO-3",),
    "mobile-tls-bypass-indicator": ("MASVS-NETWORK-2",),
    "mobile-no-certificate-pinning": ("MASVS-NETWORK-2",),
    "mobile-user-trust-anchors": ("MASVS-NETWORK-1",),
    "mobile-outdated-sdk": ("MASVS-CODE-4",),
    "mobile-native-code": ("MASVS-RESILIENCE-1",),
    "mobile-native-jni-surface": ("MASVS-RESILIENCE-1",),
    "mobile-ipc-surface": ("MASVS-PLATFORM-1",),
    "mobile-hybrid-framework": ("MASVS-PLATFORM-3",),
    "mobile-unencrypted-binary": ("MASVS-RESILIENCE-1",),
    "mobile-stack-executable": ("MASVS-RESILIENCE-1",),
    "mobile-new-exported-surface": ("MASVS-PLATFORM-1",),
}

# Conservative minimum-version floors for well-known SDKs.
_OUTDATED_SDK_MINIMUMS: dict[str, tuple[int, ...]] = {
    "OkHttp": (4, 0, 0),
    "Retrofit": (2, 6, 0),
    "Cordova": (10, 0, 0),
    "React Native": (0, 70, 0),
    "Flutter": (3, 0, 0),
}


DANGEROUS_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.CALL_PHONE",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.USE_BIOMETRIC",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ANSWER_PHONE_CALLS",
}

_PRIVILEGED_PERMISSIONS = {
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.READ_LOGS",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.MASTER_CLEAR",
    "android.permission.SHUTDOWN",
    "android.permission.BATTERY_STATS",
}


@dataclass
class MobileObservation:
    vuln_class: str
    location: str
    severity: str
    confidence: str
    evidence: str
    promote: bool = False
    masvs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.masvs:
            self.masvs = MASVS_BY_CLASS.get(self.vuln_class, ())

    def to_dict(self) -> dict:
        return {
            "vuln_class": self.vuln_class,
            "location": self.location,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "promote": self.promote,
            "masvs": list(self.masvs or MASVS_BY_CLASS.get(self.vuln_class, ())),
        }


def _target_sdk(app: MobileApp) -> int | None:
    value = app.target_sdk
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _min_sdk(app: MobileApp) -> int | None:
    value = app.min_sdk
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def exported_severity(kind: str) -> str:
    return {
        "provider": "high",
        "activity": "medium",
        "activity_alias": "medium",
        "service": "medium",
        "receiver": "medium",
    }.get(kind, "medium")


def analyze(app: MobileApp) -> list[MobileObservation]:
    observations: list[MobileObservation] = []
    package = app.package_name or app.sha256
    target = _target_sdk(app)
    minimum = _min_sdk(app)

    def add(
        vuln_class: str,
        location: str,
        severity: str,
        confidence: str,
        evidence: str,
        promote: bool = False,
    ) -> None:
        observations.append(
            MobileObservation(vuln_class, location, severity, confidence, evidence, promote)
        )

    if app.debuggable:
        add(
            "mobile-debuggable",
            f"{package}/AndroidManifest.xml:application",
            "high",
            "high",
            "android:debuggable=true",
            promote=True,
        )
    if app.allow_backup:
        add(
            "mobile-allow-backup",
            f"{package}/AndroidManifest.xml:application",
            "medium",
            "medium",
            "android:allowBackup=true",
            promote=True,
        )
    if app.uses_cleartext_traffic:
        add(
            "mobile-cleartext-traffic",
            f"{package}/AndroidManifest.xml:application",
            "medium",
            "high",
            "android:usesCleartextTraffic=true" + (f" (targetSdk={target})" if target else ""),
            promote=True,
        )
    if target is not None and target < 28:
        add(
            "mobile-old-target-sdk",
            f"{package}/AndroidManifest.xml:uses-sdk",
            "low",
            "high",
            f"targetSdkVersion={target} (<28 default-cleartext era)",
            promote=True,
        )
    if minimum is not None and minimum < 21:
        add(
            "mobile-old-min-sdk",
            f"{package}/AndroidManifest.xml:uses-sdk",
            "low",
            "medium",
            f"minSdkVersion={minimum}",
            promote=False,
        )
    if app.request_legacy_storage:
        add(
            "mobile-legacy-storage",
            f"{package}/AndroidManifest.xml:application",
            "low",
            "medium",
            "android:requestLegacyExternalStorage=true",
        )

    defined = app.manifest.get("defined_permissions") or {}

    def guard_level(permission: str) -> str:
        if permission in defined:
            return {"0": "normal", "1": "signature", "2": "privileged", "3": "development"}.get(
                str(defined[permission]), UNKNOWN
            )
        return protection_level(permission)

    for comp in app.components:
        if not comp.exported:
            continue
        location = f"{package}/{comp.kind}:{comp.name}"
        if comp.permission:
            level = guard_level(comp.permission)
            if level in ("signature", "privileged"):
                continue  # real trust boundary
            add(
                "mobile-exported-component-weak-permission",
                location,
                "low",
                "medium",
                f"exported {comp.kind} guarded only by {level}-level permission {comp.permission}",
            )
            continue
        implicit = not comp.exported_explicit
        if comp.kind == "provider":
            add(
                "mobile-exported-provider",
                location,
                "high",
                "high" if not implicit else "medium",
                f"exported provider{(comp.authorities and ' authorities=' + comp.authorities) or ''}",
                promote=True,
            )
        else:
            add(
                "mobile-exported-component",
                location,
                exported_severity(comp.kind),
                "medium",
                f"exported {comp.kind} without permission guard"
                + (" (implicit via intent-filter)" if implicit else ""),
                promote=(comp.kind in ("provider", "service")),
            )
        if comp.grant_uri_permissions:
            add(
                "mobile-exported-provider-grant-uri",
                location,
                "medium",
                "medium",
                "grantUriPermissions=true on exported provider",
            )

    dangerous = [p.name for p in app.permissions if p.name in DANGEROUS_PERMISSIONS]
    privileged = [p.name for p in app.permissions if p.name in _PRIVILEGED_PERMISSIONS]
    for permission in dangerous:
        add(
            "mobile-dangerous-permission",
            f"{package}/permission:{permission}",
            "low",
            "medium",
            f"dangerous permission requested: {permission}",
        )
    for permission in privileged:
        add(
            "mobile-privileged-permission",
            f"{package}/permission:{permission}",
            "high",
            "high",
            f"signature/privileged permission requested: {permission}",
            promote=True,
        )
    if len(dangerous) >= 8:
        add(
            "mobile-excessive-permissions",
            f"{package}/AndroidManifest.xml:uses-permission",
            "medium",
            "medium",
            f"{len(dangerous)} dangerous permissions requested",
        )

    for link in app.deep_links:
        lowered = link.lower()
        if lowered.startswith(("http://", "https://")):
            add(
                "mobile-deep-link-web",
                f"{package}/deep-link:{link}",
                "low",
                "medium",
                f"BROWSABLE/web deep link: {link}",
            )
        elif lowered.startswith("http:"):
            add(
                "mobile-deep-link-cleartext",
                f"{package}/deep-link:{link}",
                "medium",
                "medium",
                f"cleartext deep link scheme: {link}",
                promote=True,
            )

    for secret in app.secrets:
        add(
            "mobile-hardcoded-secret",
            f"{package}/secret:{secret.kind}:{secret.redacted}",
            "high" if secret.confidence >= 85 else "medium",
            "high" if secret.confidence >= 85 else "medium",
            f"{secret.kind} candidate {secret.redacted} in {secret.source} (confidence {secret.confidence})",
            promote=secret.confidence >= 85,
        )

    indicators = " ".join(str(x) for x in (app.manifest.get("indicators") or []))
    if re.search(
        r"setJavaScriptEnabled|addJavascriptInterface|setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs",
        indicators,
    ):
        add(
            "mobile-insecure-webview",
            f"{package}/dex:webview",
            "medium",
            "medium",
            "WebView dangerous API string present",
        )
    if re.search(r"DES/ECB", indicators):
        add(
            "mobile-weak-cryptography",
            f"{package}/dex:crypto",
            "low",
            "low",
            "DES/ECB string present",
        )
    if re.search(r"HostnameVerifier|TrustManager|checkServerTrusted", indicators):
        add(
            "mobile-tls-bypass-indicator",
            f"{package}/dex:tls",
            "medium",
            "low",
            "custom TrustManager/HostnameVerifier string present (verify in code review)",
        )
    has_pinning = bool(re.search(r"pin-set|CertificatePinner", indicators))
    if app.endpoints and not has_pinning and app.network_security_config:
        add(
            "mobile-no-certificate-pinning",
            f"{package}/network-security-config:{app.network_security_config}",
            "low",
            "low",
            "networkSecurityConfig present without obvious pin-set/CertificatePinner",
        )
    if any(ep.scheme == "http" for ep in app.endpoints):
        http_count = sum(1 for ep in app.endpoints if ep.scheme == "http")
        add(
            "mobile-cleartext-endpoint",
            f"{package}/dex:http-endpoints",
            "medium",
            "medium",
            f"{http_count} cleartext http endpoint(s) in binary strings",
        )

    # -- Network security config -------------------------------------------
    netsec = app.network_security or {}
    for host in netsec.get("cleartext_domains") or []:
        add(
            "mobile-cleartext-domain",
            f"{package}/network-security-config:{host}",
            "medium",
            "high",
            f"cleartextTrafficPermitted for {host}",
        )
    if netsec.get("user_trust_anchors"):
        add(
            "mobile-user-trust-anchors",
            f"{package}/network-security-config",
            "medium",
            "medium",
            "user-installed certificates trusted (MITM surface)",
        )
    if (
        netsec.get("sources")
        and not (netsec.get("pin_sets"))
        and app.endpoints
        and not re.search(r"CertificatePinner|pin-set", indicators)
    ):
        add(
            "mobile-no-certificate-pinning",
            f"{package}/network-security-config",
            "low",
            "medium",
            "networkSecurityConfig without pin-set and no CertificatePinner strings",
        )

    # -- Crypto / randomness depth ------------------------------------------
    if re.search(r"\bMD5\b|\"MD5\"|/MD5|SHA1|\"SHA-1\"", indicators):
        add("mobile-weak-hash", f"{package}/dex:hash", "low", "low", "MD5/SHA1 string present")
    if "java/util/Random" in indicators and "SecureRandom" not in indicators:
        add(
            "mobile-insecure-random",
            f"{package}/dex:random",
            "low",
            "low",
            "java.util.Random present without SecureRandom",
        )
    if "setWebContentsDebuggingEnabled" in indicators:
        add(
            "mobile-webview-debugging",
            f"{package}/dex:webview-debugging",
            "medium",
            "medium",
            "WebView.setWebContentsDebuggingEnabled present",
        )

    # -- SDK age / framework -------------------------------------------------
    for sdk in app.sdks:
        floor = _OUTDATED_SDK_MINIMUMS.get(sdk.name)
        if floor and sdk.version:
            nums = tuple(int(p) for p in re.findall(r"\d+", sdk.version)[:3])
            nums = nums + (0,) * (3 - len(nums))
            if nums < floor:
                add(
                    "mobile-outdated-sdk",
                    f"{package}/sdk:{sdk.name}",
                    "low",
                    "medium",
                    f"{sdk.name} {sdk.version} below floor {'.'.join(map(str, floor))} (check CVEs)",
                )
    if app.framework in ("Cordova", "Xamarin/Mono"):
        add(
            "mobile-hybrid-framework",
            f"{package}/framework:{app.framework}",
            "low",
            "medium",
            f"hybrid {app.framework} app (WebView attack surface)",
        )

    # -- Native / IPC structure ----------------------------------------------
    if app.native_methods:
        add(
            "mobile-native-code",
            f"{package}/dex:native-methods",
            "low",
            "medium",
            f"{len(app.native_methods)} native method(s), e.g. {app.native_methods[0]}",
        )
    jni_total = sum(len(d.get("jni_exports") or []) for d in (app.native_libraries_detail or []))
    if jni_total:
        add(
            "mobile-native-jni-surface",
            f"{package}/lib:jni",
            "low",
            "medium",
            f"{jni_total} JNI export(s) across native libraries",
        )
    if app.ipc_classes:
        sample = next(iter(app.ipc_classes.items()))
        add(
            "mobile-ipc-surface",
            f"{package}/dex:ipc",
            "low",
            "medium",
            f"{len(app.ipc_classes)} Binder/IPC class(es), e.g. {sample[0]} ({sample[1]})",
        )

    # -- iOS specifics ---------------------------------------------------------
    if app.platform == "ios":
        if "unencrypted-binary" in (app.manifest.get("indicators") or []):
            add(
                "mobile-unencrypted-binary",
                f"{package}/macho:cryptid",
                "medium",
                "medium",
                "Mach-O cryptid=0 (unencrypted executable)",
            )
        if "stack-executable" in (app.manifest.get("indicators") or []):
            add(
                "mobile-stack-executable",
                f"{package}/macho:flags",
                "low",
                "medium",
                "MH_ALLOW_STACK_EXECUTION set",
            )

    return observations
