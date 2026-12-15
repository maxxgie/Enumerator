from __future__ import annotations

import re
from dataclasses import dataclass

from .models import MobileApp
from .permissions import UNKNOWN, protection_level

MASVS_BY_CLASS: dict[str, tuple[str, ...]] = {
    "mobile-debuggable": ("MASVS-RESILIENCE-1",),
    "mobile-allow-backup": ("MASVS-STORAGE-2",),
    "mobile-backup-sensitive-data": ("MASVS-STORAGE-2",),
    "mobile-test-only": ("MASVS-RESILIENCE-1",),
    "mobile-no-code": ("MASVS-PLATFORM-2",),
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
    "mobile-exported-provider-path-permission": ("MASVS-PLATFORM-1",),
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
    "mobile-outdated-native-library": ("MASVS-CODE-4",),
    "mobile-native-code": ("MASVS-RESILIENCE-1",),
    "mobile-native-jni-surface": ("MASVS-RESILIENCE-1",),
    "mobile-ipc-surface": ("MASVS-PLATFORM-1",),
    "mobile-hybrid-framework": ("MASVS-PLATFORM-3",),
    "mobile-unencrypted-binary": ("MASVS-RESILIENCE-1",),
    "mobile-stack-executable": ("MASVS-RESILIENCE-1",),
    "mobile-dex-tls-bypass-api": ("MASVS-NETWORK-2",),
    "mobile-dynamic-code-loading": ("MASVS-RESILIENCE-1",),
    "mobile-device-identifier-access": ("MASVS-PRIVACY-1",),
    "mobile-reflection-heavy": ("MASVS-RESILIENCE-1",),
    "mobile-accessibility-service-content": ("MASVS-PLATFORM-1", "MASVS-PRIVACY-1"),
    "mobile-device-admin-policies": ("MASVS-PLATFORM-1",),
    "mobile-sensitive-service": ("MASVS-PLATFORM-1",),
    "mobile-cordova-allowlist-wildcard": ("MASVS-PLATFORM-3",),
    "mobile-hybrid-cleartext-config": ("MASVS-NETWORK-1",),
    "mobile-remote-code-server": ("MASVS-RESILIENCE-1",),
    "mobile-ios-tracking": ("MASVS-PRIVACY-1",),
    "mobile-ios-missing-api-reason": ("MASVS-PRIVACY-2",),
    "mobile-ios-get-task-allow": ("MASVS-RESILIENCE-1",),
    "mobile-ios-sensitive-entitlement": ("MASVS-PLATFORM-1",),
    "mobile-packed-app": ("MASVS-RESILIENCE-1",),
    "mobile-obfuscated-dynamic-loading": ("MASVS-RESILIENCE-1",),
    "mobile-debug-certificate": ("MASVS-RESILIENCE-1",),
    "mobile-weak-signing": ("MASVS-RESILIENCE-1",),
    "mobile-signature-verification-failed": ("MASVS-RESILIENCE-1",),
    "mobile-unsigned-app": ("MASVS-RESILIENCE-1",),
    "mobile-expired-signing-certificate": ("MASVS-RESILIENCE-1",),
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

# Minimum-version floors for embedded native libraries (EOL-based).
_OUTDATED_NATIVE_MINIMUMS: dict[str, tuple[int, ...]] = {
    "OpenSSL": (1, 1, 1),
    "libcurl": (7, 70, 0),
    "zlib": (1, 2, 12),
    "mbedTLS": (2, 28, 0),
    "FFmpeg": (4, 0, 0),
    "libpng": (1, 6, 0),
    "expat": (2, 2, 0),
    "SQLite": (3, 35, 0),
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
        backup = app.manifest.get("backup") or {}
        sensitive = backup.get("sensitive_included") or []
        if sensitive:
            add(
                "mobile-backup-sensitive-data",
                f"{package}/AndroidManifest.xml:application",
                "medium",
                "high",
                "android:allowBackup=true with backup rules including sensitive "
                f"domain(s): {', '.join(sensitive)}",
                promote=True,
            )
        elif backup.get("has_rules"):
            # Rules restrict backup to non-sensitive domains only.
            add(
                "mobile-allow-backup",
                f"{package}/AndroidManifest.xml:application",
                "low",
                "medium",
                "android:allowBackup=true but backup rules restrict included "
                f"domains to {', '.join(backup.get('included_domains') or []) or '(none)'}",
            )
        else:
            add(
                "mobile-allow-backup",
                f"{package}/AndroidManifest.xml:application",
                "medium",
                "medium",
                "android:allowBackup=true",
                promote=True,
            )
    if app.test_only:
        add(
            "mobile-test-only",
            f"{package}/AndroidManifest.xml:application",
            "medium",
            "high",
            "android:testOnly=true (test instrumentation hooks may be present)",
        )
    if app.has_code is False:
        add(
            "mobile-no-code",
            f"{package}/AndroidManifest.xml:application",
            "low",
            "medium",
            "android:hasCode=false (components are stubs; verify IPC surface)",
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
        # Effective guards: provider read/write permissions override the
        # blanket android:permission for their respective operations.
        if comp.kind == "provider":
            read_guard = comp.read_permission or comp.permission
            write_guard = comp.write_permission or comp.permission
            guards = [g for g in dict.fromkeys([read_guard, write_guard]) if g]
        else:
            guards = [comp.permission] if comp.permission else []
        if guards:
            weak = [
                (g, guard_level(g))
                for g in guards
                if guard_level(g) not in ("signature", "privileged")
            ]
            if not weak:
                continue  # real trust boundary on every operation
            weak_names = ", ".join(f"{g} ({lvl}-level)" for g, lvl in weak)
            add(
                "mobile-exported-component-weak-permission",
                location,
                "low",
                "medium",
                f"exported {comp.kind} guarded only by weak permission(s): {weak_names}",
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
        if comp.kind == "provider" and comp.path_permissions:
            add(
                "mobile-exported-provider-path-permission",
                location,
                "low",
                "medium",
                f"pathPermission guards only a subset of provider paths: {comp.path_permissions}",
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
    for detail in app.native_libraries_detail or []:
        lib_name = str(detail.get("name") or "")
        for ver in detail.get("versions") or []:
            library = str(ver.get("library") or "")
            floor = _OUTDATED_NATIVE_MINIMUMS.get(library)
            version = str(ver.get("version") or "")
            if not floor or not version:
                continue
            nums = tuple(int(p) for p in re.findall(r"\d+", version)[:3])
            nums = nums + (0,) * (3 - len(nums))
            if nums < floor:
                add(
                    "mobile-outdated-native-library",
                    f"{package}/lib:{lib_name}:{library}",
                    "medium",
                    "medium",
                    f"{library} {version} in {lib_name} below floor "
                    f"{'.'.join(map(str, floor))} (check CVEs)",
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

    # -- DEX API-usage inventory ---------------------------------------------
    api_usage = app.dex_api_usage or app.manifest.get("dex_api_usage") or {}

    def _api_examples(category: str) -> tuple[int, str]:
        slot = api_usage.get(category) or {}
        examples = slot.get("examples") or []
        return int(slot.get("count") or 0), (examples[0] if examples else "")

    tls_count, tls_example = _api_examples("tls_bypass")
    if tls_count:
        add(
            "mobile-dex-tls-bypass-api",
            f"{package}/dex:tls-api",
            "medium",
            "medium",
            f"custom TrustManager/HostnameVerifier API ref ({tls_count}): {tls_example}",
        )
    dyn_count, dyn_example = _api_examples("dynamic_loading")
    if dyn_count:
        add(
            "mobile-dynamic-code-loading",
            f"{package}/dex:dynamic-loading",
            "medium",
            "medium",
            f"dynamic code loading / process execution API ref ({dyn_count}): {dyn_example}",
        )
    id_count, id_example = _api_examples("device_identity")
    if id_count:
        add(
            "mobile-device-identifier-access",
            f"{package}/dex:device-identity",
            "low",
            "medium",
            f"persistent device identifier API ref ({id_count}): {id_example}",
        )
    refl_count, refl_example = _api_examples("reflection")
    if refl_count >= 5:
        add(
            "mobile-reflection-heavy",
            f"{package}/dex:reflection",
            "low",
            "low",
            f"{refl_count} reflection API ref(s), e.g. {refl_example} (obfuscation/packing signal)",
        )

    # -- Sensitive service capabilities ---------------------------------------
    for svc in app.service_configs or app.manifest.get("service_configs") or []:
        svc_kind = str(svc.get("service_kind") or "")
        svc_name = str(svc.get("component") or "")
        svc_location = f"{package}/service-config:{svc_kind}:{svc_name}"
        attrs = svc.get("attributes") or {}
        if svc_kind == "accessibility":
            retr = str(attrs.get("canRetrieveWindowContent") or "").lower()
            if retr == "true":
                add(
                    "mobile-accessibility-service-content",
                    svc_location,
                    "medium",
                    "high",
                    f"accessibility service {svc_name} canRetrieveWindowContent=true "
                    f"(config {svc.get('config_source') or 'unresolved'})",
                    promote=True,
                )
            else:
                add(
                    "mobile-sensitive-service",
                    svc_location,
                    "low",
                    "medium",
                    f"accessibility service {svc_name} declared",
                )
        elif svc_kind == "device_admin":
            policies = [str(p) for p in (svc.get("policies") or [])]
            dangerous = [p for p in policies if p in ("wipe-data", "reset-password")]
            add(
                "mobile-device-admin-policies",
                svc_location,
                "medium" if dangerous else "low",
                "high",
                f"device-admin receiver {svc_name} policies: {', '.join(policies) or '(unparsed)'}",
                promote=bool(dangerous),
            )
        else:
            add(
                "mobile-sensitive-service",
                svc_location,
                "low",
                "medium",
                f"{svc_kind} service {svc_name} declared"
                + (f" (config {svc.get('config_source')})" if svc.get("config_source") else ""),
            )

    # -- Hybrid framework configuration ---------------------------------------
    hybrid = app.hybrid_config or app.manifest.get("hybrid") or {}
    cordova = hybrid.get("cordova") or {}
    if cordova.get("access_wildcard") or "*" in (cordova.get("allow_navigation") or []):
        add(
            "mobile-cordova-allowlist-wildcard",
            f"{package}/hybrid:cordova-config",
            "medium",
            "high",
            "Cordova config allows wildcard access/navigation (origin=\"*\")",
        )
    capacitor = hybrid.get("capacitor") or {}
    cap_server = capacitor.get("server") or {}
    if cap_server.get("cleartext") is True or str(
        (cordova.get("preferences") or {}).get("usesCleartextTraffic") or ""
    ).lower() == "true":
        add(
            "mobile-hybrid-cleartext-config",
            f"{package}/hybrid:cleartext",
            "medium",
            "high",
            "hybrid framework config enables cleartext traffic",
        )
    if cap_server.get("url"):
        add(
            "mobile-remote-code-server",
            f"{package}/hybrid:capacitor-server",
            "medium",
            "medium",
            f"Capacitor server.url loads remote code/content: {cap_server.get('url')}",
        )

    # -- Packer / obfuscation --------------------------------------------------
    packer = app.packer_info or app.manifest.get("packer") or {}
    for hit in packer.get("packers") or []:
        add(
            "mobile-packed-app",
            f"{package}/packer:{hit.get('packer')}",
            "medium",
            "high",
            f"commercial packer detected: {hit.get('packer')} (marker: {hit.get('evidence')}); "
            "static DEX surface is incomplete",
        )
    obfuscation = packer.get("obfuscation") or {}
    if obfuscation.get("obfuscated") and packer.get("dynamic_loading_refs"):
        add(
            "mobile-obfuscated-dynamic-loading",
            f"{package}/dex:obfuscated-dynamic",
            "low",
            "medium",
            f"{obfuscation.get('short_name_ratio')} of class names are <=2 chars "
            f"and {packer.get('dynamic_loading_refs')} dynamic-loading API ref(s) present",
        )

    # -- Signing health ---------------------------------------------------------
    signing = app.signing_health or app.manifest.get("signing_health") or {}
    for cert_h in signing.get("certificates") or []:
        short = (cert_h.get("sha256") or "")[:16]
        if cert_h.get("is_debug"):
            add(
                "mobile-debug-certificate",
                f"{package}/signing:{short}",
                "medium",
                "high",
                f"debug signing certificate: {cert_h.get('subject')}",
            )
        weak_bits = []
        if cert_h.get("weak_signature_algorithm"):
            weak_bits.append(f"signature algorithm {cert_h.get('weak_signature_algorithm')}")
        if cert_h.get("small_key"):
            weak_bits.append(
                f"{cert_h.get('key_algorithm')} key of {cert_h.get('key_size')} bits"
            )
        if weak_bits:
            add(
                "mobile-weak-signing",
                f"{package}/signing:{short}",
                "medium",
                "high",
                "weak signing: " + "; ".join(weak_bits),
            )
        if cert_h.get("expired") or cert_h.get("not_yet_valid"):
            add(
                "mobile-expired-signing-certificate",
                f"{package}/signing:{short}",
                "low",
                "medium",
                "signing certificate validity window does not cover analysis time: "
                f"{cert_h.get('subject')}",
            )
    if signing.get("verified") is False:
        failed = []
        v1 = signing.get("v1") or {}
        if v1.get("mismatched"):
            failed.append(f"MANIFEST.MF digest mismatch for {len(v1['mismatched'])} entr(ies)")
        if v1.get("manifest_digest_verified") is False:
            failed.append("SF manifest digest mismatch")
        pkcs7 = signing.get("pkcs7") or {}
        if pkcs7.get("verified") is False:
            failed.append("PKCS#7 signature invalid")
        add(
            "mobile-signature-verification-failed",
            f"{package}/signing:verification",
            "high",
            "high",
            "signature verification failed: " + ("; ".join(failed) or "unknown check"),
            promote=True,
        )
    if app.platform == "android" and not app.certificates and signing.get("issues") and "unsigned" in (signing.get("issues") or []):
        add(
            "mobile-unsigned-app",
            f"{package}/signing:missing",
            "medium",
            "high",
            "no signing certificate found (unsigned APK)",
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
        ios_info = app.manifest.get("ios") or {}
        entitlements = ios_info.get("entitlements") or {}
        if entitlements.get("get-task-allow") is True:
            add(
                "mobile-ios-get-task-allow",
                f"{package}/macho:entitlements",
                "high",
                "high",
                "get-task-allow entitlement present (debugger attach permitted)",
                promote=True,
            )
        _SENSITIVE_ENTITLEMENTS = (
            "com.apple.developer.networking.vpn.api",
            "com.apple.developer.networking.networkextension",
            "com.apple.security.application-groups",
            "keychain-access-groups",
        )
        for key in _SENSITIVE_ENTITLEMENTS:
            if key in entitlements:
                add(
                    "mobile-ios-sensitive-entitlement",
                    f"{package}/macho:entitlements:{key}",
                    "low",
                    "medium",
                    f"sensitive entitlement present: {key}",
                )
        privacy = app.manifest.get("ios_privacy") or {}
        if privacy.get("tracking") is True:
            domains = ", ".join(privacy.get("tracking_domains") or []) or "(App Tracking Transparency)"
            add(
                "mobile-ios-tracking",
                f"{package}/privacy:tracking",
                "low",
                "high",
                f"NSPrivacyTracking=true; tracking domains: {domains}",
            )
        for entry in privacy.get("accessed_api_types") or []:
            if entry.get("api_type") and not entry.get("reasons"):
                add(
                    "mobile-ios-missing-api-reason",
                    f"{package}/privacy:accessed-api:{entry.get('api_type')}",
                    "low",
                    "medium",
                    f"required-reason API {entry.get('api_type')} declared without reasons",
                )

    return observations
