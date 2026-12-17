from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from .axml import parse_manifest
from .backup import scan_backup_rules
from .dex import parse_dex
from .hybrid import scan_hybrid_configs
from .models import (
    CertificateInfo,
    Component,
    EndpointCandidate,
    IntentFilter,
    MobileApp,
    Permission,
    SdkInfo,
    SecretCandidate,
)
from .native import inspect_native
from .netsec import scan_network_security
from .packer import detect_packer
from .permissions import protection_level
from .service_configs import scan_service_configs
from .signing import analyze_signing

_MAX_DEX_BYTES = 96 * 1024 * 1024
_MAX_ASSET_BYTES = 16 * 1024 * 1024
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}\x00-\x1f]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|app|dev|co|me|info|biz|xyz|tv|cc|us|uk|de|fr|jp|cn|in|br|au|ca|gg|sh|run|live|online|site|cloud|finance|health|edu|gov)\b",
    re.IGNORECASE,
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _cert_from_der(der: bytes, scheme: str) -> CertificateInfo | None:
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        info = CertificateInfo(
            sha256=hashlib.sha256(der).hexdigest(),
            sha1=hashlib.sha1(der).hexdigest(),
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            serial=format(cert.serial_number, "x"),
            scheme=scheme,
            signature_algorithm=cert.signature_algorithm_oid.dotted_string,
        )
        try:
            info.not_before = cert.not_valid_before_utc.isoformat()
            info.not_after = cert.not_valid_after_utc.isoformat()
        except Exception:
            try:
                info.not_before = cert.not_valid_before.isoformat()
                info.not_after = cert.not_valid_after.isoformat()
            except Exception:
                pass
        try:
            from cryptography.hazmat.primitives.asymmetric import ec, rsa
            from cryptography.hazmat.primitives.asymmetric.dsa import DSAPublicKey

            pub = cert.public_key()
            if isinstance(pub, rsa.RSAPublicKey):
                info.key_algorithm = "RSA"
                info.key_size = pub.key_size
            elif isinstance(pub, ec.EllipticCurvePublicKey):
                info.key_algorithm = "EC"
                info.key_size = pub.curve.key_size
            elif isinstance(pub, DSAPublicKey):
                info.key_algorithm = "DSA"
                info.key_size = pub.key_size
            else:
                info.key_algorithm = type(pub).__name__
        except Exception:
            pass
        return info
    except Exception:
        return None


def _read_len_prefixed(data: bytes, off: int) -> tuple[bytes, int] | None:
    if off + 4 > len(data):
        return None
    size = struct.unpack_from("<I", data, off)[0]
    start = off + 4
    if size < 0 or start + size > len(data):
        return None
    return data[start : start + size], start + size


def _v2_cert_ders(data: bytes) -> list[bytes]:
    ders: list[bytes] = []
    if len(data) < 22:
        return ders
    eocd_at = data.rfind(b"PK\x05\x06")
    if eocd_at < 0:
        return ders
    try:
        cd_offset = struct.unpack_from("<I", data, eocd_at + 16)[0]
    except Exception:
        return ders
    magic_at = cd_offset - 24
    if magic_at < 24 or data[magic_at : magic_at + 16] != b"APK Sig Block 42":
        return ders
    block_size_head = struct.unpack_from("<Q", data, magic_at - 8)[0]
    block_start = cd_offset - 24 - block_size_head
    if block_start < 0:
        return ders
    off = block_start + 8
    while off + 12 <= magic_at - 8:
        try:
            pair_size = struct.unpack_from("<Q", data, off)[0]
        except Exception:
            break
        if pair_size < 4 or off + 8 + pair_size > magic_at:
            break
        block_id = struct.unpack_from("<I", data, off + 8)[0]
        value_at = off + 12
        if block_id in (0x7109871A, 0xF05368C0):
            try:
                outer = _read_len_prefixed(data, value_at)
                if outer:
                    signers_blob = outer[0]
                    soff = 0
                    for _s in range(16):
                        signer = _read_len_prefixed(signers_blob, soff)
                        if not signer:
                            break
                        soff = signer[1]
                        signed_data_lp = _read_len_prefixed(signer[0], 0)
                        if not signed_data_lp:
                            continue
                        signed_data = signed_data_lp[0]
                        digests_lp = _read_len_prefixed(signed_data, 0)
                        if not digests_lp:
                            continue
                        certs_lp = _read_len_prefixed(signed_data, digests_lp[1])
                        if not certs_lp:
                            continue
                        certs_blob = certs_lp[0]
                        coff = 0
                        for _cert in range(16):
                            cert_lp = _read_len_prefixed(certs_blob, coff)
                            if not cert_lp:
                                break
                            coff = cert_lp[1]
                            if cert_lp[0]:
                                ders.append(cert_lp[0])
            except Exception:
                pass
        off += 8 + pair_size
    return ders


def extract_certificates(path: Path, archive: zipfile.ZipFile) -> list[CertificateInfo]:
    infos: list[CertificateInfo] = []
    seen: set[str] = set()
    try:
        data_head = path.read_bytes() if path.stat().st_size <= 512 * 1024 * 1024 else b""
    except OSError:
        data_head = b""
    if data_head:
        for der in _v2_cert_ders(data_head):
            info = _cert_from_der(der, "v2/v3")
            if info and info.sha256 not in seen:
                seen.add(info.sha256)
                infos.append(info)
    if not infos:
        for name in archive.namelist():
            upper = name.upper()
            if upper.startswith("META-INF/") and upper.rsplit(".", 1)[-1] in ("RSA", "DSA", "EC"):
                try:
                    raw = archive.read(name)
                except Exception:
                    continue
                ders: list[bytes] = []
                try:
                    from cryptography.hazmat.primitives.serialization import pkcs7

                    cert_objs = []
                    loader = getattr(pkcs7, "load_der_pkcs7_certificates", None)
                    if loader is not None:
                        cert_objs = loader(raw)
                    elif hasattr(pkcs7, "load_der_pkcs7_data"):
                        loaded = pkcs7.load_der_pkcs7_data(raw)
                        cert_objs = list(getattr(loaded, "certificates", []) or [])
                    for cert in cert_objs:
                        ders.append(cert.public_bytes(Encoding_DER()))
                except Exception:
                    ders = []
                if not ders:
                    idx = raw.find(b"\x30\x82")
                    if idx >= 0:
                        ders = [raw[idx:]]
                for der in ders:
                    info = _cert_from_der(der, "v1")
                    if info and info.sha256 not in seen:
                        seen.add(info.sha256)
                        infos.append(info)
    return infos


def Encoding_DER():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], int], ...] = (
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 95),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), 90),
    ("firebase-url", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com", re.IGNORECASE), 80),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"), 85),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), 90),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), 98),
    (
        "generic-secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|api[_-]?secret|client[_-]?secret|auth[_-]?token|access[_-]?token|password|passwd|secret)\s*[:=]\s*[\"']?[A-Za-z0-9_\-\./+=]{8,}"
        ),
        65,
    ),
    ("bearer-token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.]{16,}"), 75),
    ("basic-auth", re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}"), 70),
)


def _redact(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "***" + value[-2:]


def scan_secrets(texts: list[str], source: str, limit: int = 50) -> list[SecretCandidate]:
    found: list[SecretCandidate] = []
    seen: set[tuple[str, str]] = set()
    joined = "\n".join(texts)
    for kind, pattern, confidence in _SECRET_PATTERNS:
        for match in pattern.finditer(joined):
            token = match.group(0)
            key = (kind, token)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                SecretCandidate(
                    kind=kind, redacted=_redact(token), source=source, confidence=confidence
                )
            )
            if len(found) >= limit:
                return found
    return found


_SDK_SIGNATURES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Firebase", "backend", re.compile(r"firebase|com/google/firebase", re.IGNORECASE)),
    (
        "Google Play Services",
        "sdk",
        re.compile(r"com/google/android/gms|play-services", re.IGNORECASE),
    ),
    ("OkHttp", "networking", re.compile(r"okhttp3|com/squareup/okhttp", re.IGNORECASE)),
    ("Retrofit", "networking", re.compile(r"retrofit2|com/squareup/retrofit", re.IGNORECASE)),
    ("Ktor", "networking", re.compile(r"io/ktor|ktor-client", re.IGNORECASE)),
    (
        "React Native",
        "framework",
        re.compile(r"reactnative|libreactnative|index\.android\.bundle", re.IGNORECASE),
    ),
    ("Flutter", "framework", re.compile(r"libflutter\.so|libapp\.so|flutter", re.IGNORECASE)),
    ("Cordova", "framework", re.compile(r"cordova|org/apache/cordova", re.IGNORECASE)),
    ("Xamarin/Mono", "framework", re.compile(r"xamarin|libmonodroid|libxamarin", re.IGNORECASE)),
    ("Unity", "framework", re.compile(r"libunity\.so|libil2cpp\.so|unity3d", re.IGNORECASE)),
    ("AWS Mobile SDK", "cloud", re.compile(r"com/amazonaws|aws-sdk", re.IGNORECASE)),
    ("Azure Mobile SDK", "cloud", re.compile(r"com/microsoft/azure|azure-core", re.IGNORECASE)),
    ("Sentry", "monitoring", re.compile(r"io/sentry|sentry-android", re.IGNORECASE)),
    ("Mixpanel", "analytics", re.compile(r"mixpanel", re.IGNORECASE)),
    ("Segment", "analytics", re.compile(r"com/segment|analytics-android", re.IGNORECASE)),
    ("AppsFlyer", "analytics", re.compile(r"appsflyer", re.IGNORECASE)),
    ("Branch", "deep-linking", re.compile(r"io/branch|branch-sdk", re.IGNORECASE)),
    ("Facebook SDK", "sdk", re.compile(r"com/facebook|facebook-sdk", re.IGNORECASE)),
    ("Twitter SDK", "sdk", re.compile(r"com/twitter|twitter-core", re.IGNORECASE)),
    ("Room", "database", re.compile(r"androidx/room|room-runtime", re.IGNORECASE)),
    ("WorkManager", "framework", re.compile(r"androidx/work|workmanager", re.IGNORECASE)),
    ("Dagger/Hilt", "framework", re.compile(r"dagger|hilt", re.IGNORECASE)),
    ("Coil/Glide/Picasso", "image", re.compile(r"coil|glide|picasso", re.IGNORECASE)),
    ("WebRTC", "media", re.compile(r"webrtc|org/webrtc", re.IGNORECASE)),
    ("ExoPlayer/Media3", "media", re.compile(r"exoplayer|media3", re.IGNORECASE)),
)


def detect_sdks(text: str, entry_names: list[str]) -> list[SdkInfo]:
    haystack = text + "\n" + "\n".join(entry_names)
    found: list[SdkInfo] = []
    for name, category, pattern in _SDK_SIGNATURES:
        match = pattern.search(haystack)
        if match:
            version = ""
            vm = re.search(
                re.escape(name.split("/")[0]) + r"[^\n]{0,20}?(\d+\.\d+(?:\.\d+)?)",
                haystack,
                re.IGNORECASE,
            )
            if vm:
                version = vm.group(1)
            found.append(
                SdkInfo(name=name, category=category, version=version, evidence=match.group(0)[:80])
            )
    return found


def extract_endpoints(
    texts: list[str], source: str = "apk-strings", limit: int = 500
) -> tuple[list[EndpointCandidate], list[str]]:
    endpoints: list[EndpointCandidate] = []
    hosts: set[str] = set()
    seen: set[str] = set()
    for text in texts:
        text = text.replace("\x00", "\n")
        for match in _URL_RE.finditer(text):
            url = match.group(0).rstrip('.,;:)"]}')
            if url in seen:
                continue
            seen.add(url)
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if host:
                hosts.add(host)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            kind = "api" if _looks_like_api(path) else "endpoint"
            endpoints.append(
                EndpointCandidate(
                    url=url,
                    host=host,
                    path=path,
                    scheme=parsed.scheme.lower(),
                    source=source,
                    kind=kind,
                )
            )
            if len(endpoints) >= limit:
                return endpoints, sorted(hosts)
    for text in texts:
        for match in _HOST_RE.finditer(text.replace("\x00", "\n")):
            host = match.group(0).lower().strip(".")
            if host and len(host) > 3:
                hosts.add(host)
    return endpoints, sorted(hosts)


def _looks_like_api(path: str) -> bool:
    lowered = (path or "").lower()
    return bool(
        re.search(
            r"/(api|v\d+|graphql|rest|auth|oauth|login|register|users?|orders?|payments?)\b",
            lowered,
        )
    )


def _to_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1"):
            return True
        if lowered in ("false", "0"):
            return False
    return None


def _to_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _str(value: object) -> str:
    return "" if value is None else str(value)


def _resolve_name(raw: str, package_name: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    if raw.startswith(".") and package_name:
        return package_name + raw
    if raw.startswith("@"):
        return raw
    return raw


def app_from_manifest_events(events: list[tuple], package_name_hint: str = "") -> MobileApp:
    app = MobileApp()
    stack: list[tuple[str, dict, Component | None, IntentFilter | None]] = []
    package_name = ""
    for kind, name, attrs in events:
        if kind == "warning":
            app.parse_warnings.append(str(name))
            continue
        if kind == "start":
            current_filter: IntentFilter | None = None
            current_component: Component | None = None
            if name == "manifest":
                package_name = _str(attrs.get("package")) or package_name_hint
                app.package_name = package_name
            elif name == "application":
                app.label = _str(attrs.get("label"))
                app.debuggable = bool(_to_bool(attrs.get("debuggable")))
                app.allow_backup = bool(_to_bool(attrs.get("allowBackup")))
                cleartext = _to_bool(attrs.get("usesCleartextTraffic"))
                app.uses_cleartext_traffic = cleartext
                app.network_security_config = _str(attrs.get("networkSecurityConfig"))
                app.extract_native_libs = _to_bool(attrs.get("extractNativeLibs"))
                app.request_legacy_storage = bool(
                    _to_bool(attrs.get("requestLegacyExternalStorage"))
                )
                app.test_only = bool(_to_bool(attrs.get("testOnly")))
                app.has_code = _to_bool(attrs.get("hasCode"))
                app.manifest["application"] = dict(attrs)
            elif name == "uses-sdk":
                app.min_sdk = attrs.get("minSdkVersion", app.min_sdk)
                app.target_sdk = attrs.get("targetSdkVersion", app.target_sdk)
                app.compile_sdk = attrs.get("compileSdkVersion", app.compile_sdk)
            elif name in ("uses-permission", "uses-permission-sdk-23"):
                app.permissions.append(
                    Permission(
                        name=_str(attrs.get("name")),
                        max_sdk_version=_to_int(attrs.get("maxSdkVersion")),
                        uses_permission_sdk_23=(name == "uses-permission-sdk-23"),
                    )
                )
            elif name in ("activity", "activity-alias", "service", "receiver", "provider"):
                comp_kind = {"activity-alias": "activity_alias"}.get(name, name)
                comp = Component(
                    kind=comp_kind,
                    name=_resolve_name(_str(attrs.get("name")), package_name),
                    exported=_to_bool(attrs.get("exported")),
                    exported_explicit=("exported" in attrs),
                    permission=_str(attrs.get("permission")),
                    enabled=_to_bool(attrs.get("enabled")) is not False,
                    grant_uri_permissions=bool(_to_bool(attrs.get("grantUriPermissions"))),
                    authorities=_str(attrs.get("authorities")),
                    read_permission=_str(attrs.get("readPermission")),
                    write_permission=_str(attrs.get("writePermission")),
                    path_permissions=_str(attrs.get("pathPermission")),
                    attributes={k: _str(v) for k, v in attrs.items()},
                )
                if comp_kind == "activity_alias":
                    comp.attributes["targetActivity"] = _resolve_name(
                        _str(attrs.get("targetActivity")), package_name
                    )
                app.components.append(comp)
                current_component = comp
            elif name == "intent-filter":
                current_filter = IntentFilter()
                for _parent_name, _parent_attrs, parent_comp, _pf in reversed(stack):
                    if parent_comp is not None:
                        parent_comp.intent_filters.append(current_filter)
                        break
            elif name == "action" and stack:
                for _n, _a, _c, filt in reversed(stack):
                    if filt is not None:
                        filt.actions.append(_str(attrs.get("name")))
                        break
            elif name == "category" and stack:
                for _n, _a, _c, filt in reversed(stack):
                    if filt is not None:
                        filt.categories.append(_str(attrs.get("name")))
                        break
            elif name == "data" and stack:
                for _n, _a, _c, filt in reversed(stack):
                    if filt is not None:
                        filt.data.append({k: _str(v) for k, v in attrs.items() if _str(v)})
                        break
            elif name == "uses-feature":
                feature = _str(attrs.get("name"))
                if feature:
                    app.features.append(feature)
            elif name == "queries":
                pass
            elif name == "package" and any(s[0] == "queries" for s in stack):
                host_or_pkg = _str(attrs.get("name"))
                if host_or_pkg:
                    app.queries_hosts.append(host_or_pkg)
            stack.append((name, attrs, current_component, current_filter))
        elif kind == "end":
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx][0] == name:
                    del stack[idx:]
                    break
    if not package_name:
        package_name = package_name_hint
    app.package_name = package_name
    target_int = _to_int(app.target_sdk)
    if app.uses_cleartext_traffic is None and target_int is not None:
        app.uses_cleartext_traffic = target_int < 28
    for comp in app.components:
        if comp.exported is None:
            has_filter = bool(comp.intent_filters)
            if comp.kind == "provider":
                comp.exported = has_filter or (target_int is not None and target_int < 17)
                if target_int is None or target_int < 17:
                    comp.exported = True
            elif target_int is not None and target_int >= 31:
                comp.exported = False
            else:
                comp.exported = has_filter
    return app


def _deep_links(app: MobileApp) -> list[str]:
    links: list[str] = []
    for comp in app.components:
        for filt in comp.intent_filters:
            for datum in filt.data:
                scheme = datum.get("scheme", "")
                host = datum.get("host", "")
                path = (
                    datum.get("path") or datum.get("pathPrefix") or datum.get("pathPattern") or ""
                )
                if scheme and host:
                    links.append(f"{scheme}://{host}{path}")
                elif scheme in ("http", "https"):
                    links.append(f"{scheme}://{host}{path}" if host else scheme)
                elif scheme:
                    links.append(f"{scheme}://{host}{path}" if host else f"{scheme}:")
                if host:
                    app.hosts.append(host.lower())
    app.deep_links = sorted(set(links))
    return app.deep_links


def inspect_apk(
    path: str | Path, *, max_dex_bytes: int = _MAX_DEX_BYTES, max_string_chars: int = 4_000_000
) -> MobileApp:
    apk_path = Path(path)
    if not apk_path.is_file():
        raise FileNotFoundError(str(apk_path))
    if apk_path.suffix.lower() != ".apk":
        raise ValueError(f"expected .apk file: {apk_path}")
    with zipfile.ZipFile(apk_path) as archive:
        return _inspect_zip(
            archive,
            apk_path,
            _sha256_file(apk_path),
            apk_path.stat().st_size,
            max_dex_bytes=max_dex_bytes,
            max_string_chars=max_string_chars,
        )


def _inspect_zip(
    archive: zipfile.ZipFile,
    source_path: Path,
    sha256: str,
    size_bytes: int,
    *,
    max_dex_bytes: int = _MAX_DEX_BYTES,
    max_string_chars: int = 4_000_000,
    manifest_fallback_hint: str = "",
) -> MobileApp:
    app = MobileApp(source_path=str(source_path), sha256=sha256, size_bytes=size_bytes)
    if True:
        names = archive.namelist()
        if "AndroidManifest.xml" not in names:
            raise ValueError("AndroidManifest.xml missing; not a valid APK")
        manifest_bytes = archive.read("AndroidManifest.xml")
        events = parse_manifest(manifest_bytes)
        hint = source_path.stem.split("-")[0] if str(source_path) else ""
        parsed = app_from_manifest_events(
            events, hint if re.fullmatch(r"[A-Za-z][\w.]*", hint or "") else manifest_fallback_hint
        )
        parsed.sha256 = app.sha256
        parsed.size_bytes = app.size_bytes
        parsed.source_path = app.source_path
        try:
            parsed.certificates = extract_certificates(source_path, archive)
        except Exception:
            parsed.certificates = []
        try:
            parsed.signing_health = analyze_signing(parsed.certificates, archive)
            parsed.manifest["signing_health"] = parsed.signing_health
        except Exception:
            parsed.signing_health = {}
        parsed.dex_files = sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n))
        parsed.native_libraries = sorted(
            n for n in names if n.startswith("lib/") and n.endswith(".so")
        )
        parsed.libraries = sorted(
            set(n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) > 1)
        )
        parsed.assets = sorted(n for n in names if n.startswith("assets/"))[:2000]
        texts: list[str] = []
        budget = max_dex_bytes
        all_dex_strings: list[str] = []
        total_dex_bytes = 0
        for dex_name in parsed.dex_files:
            if budget <= 0:
                break
            info = archive.getinfo(dex_name)
            take = min(info.file_size, budget)
            budget -= take
            total_dex_bytes += take
            try:
                raw = archive.read(dex_name)[:take]
            except Exception:
                continue
            dex_info = parse_dex(raw)
            if dex_info is not None:
                parsed.classes.extend(dex_info.classes)
                parsed.dex_method_count += dex_info.method_count
                parsed.dex_type_count += dex_info.type_count
                for _cat, _slot in (dex_info.api_usage or {}).items():
                    _merged = parsed.dex_api_usage.setdefault(
                        _cat, {"count": 0, "examples": []}
                    )
                    _merged["count"] += int(_slot.get("count") or 0)
                    for _ex in _slot.get("examples") or []:
                        if _ex not in _merged["examples"] and len(_merged["examples"]) < 20:
                            _merged["examples"].append(_ex)
                parsed.native_methods.extend(dex_info.native_methods)
                parsed.source_files.extend(
                    s for s in dex_info.source_files if s not in parsed.source_files
                )
                all_dex_strings.extend(dex_info.strings)
                for cls, sup in dex_info.superclasses.items():
                    if sup in ("Landroid/os/Binder;", "Ljava/lang/Object;"):
                        if sup == "Landroid/os/Binder;":
                            parsed.ipc_classes[cls] = "extends Binder"
                    iface_list = dex_info.interfaces.get(cls, [])
                    if "Landroid/os/IBinder;" in iface_list:
                        parsed.ipc_classes[cls] = "implements IBinder"
            printable = b"\n".join(m.group(0) for m in _PRINTABLE_RE.finditer(raw[:take]))
            try:
                texts.append(printable.decode("ascii", errors="ignore")[:max_string_chars])
            except Exception:
                pass
            try:
                texts.append(raw.decode("utf-8", errors="ignore")[:max_string_chars])
            except Exception:
                pass
        for asset_name in parsed.assets:
            if asset_name.endswith(
                (".json", ".xml", ".properties", ".txt", ".js", ".html", ".bundle")
            ):
                try:
                    info = archive.getinfo(asset_name)
                    if info.file_size <= _MAX_ASSET_BYTES:
                        texts.append(
                            archive.read(asset_name).decode("utf-8", errors="ignore")[:500_000]
                        )
                except Exception:
                    continue
        # Native libraries: ELF/JNI inventory + strings feed secret scan.
        native_budget = 256 * 1024 * 1024
        for lib_name in parsed.native_libraries:
            if native_budget <= 0:
                break
            try:
                lib_info_entry = archive.getinfo(lib_name)
                take = min(lib_info_entry.file_size, native_budget, 128 * 1024 * 1024)
                native_budget -= take
                raw_lib = archive.read(lib_name)[:take]
            except Exception:
                continue
            lib_detail = inspect_native(lib_name, raw_lib)
            parsed.native_libraries_detail.append(lib_detail.to_dict())
            if lib_detail.strings_sample:
                texts.append("\n".join(lib_detail.strings_sample))
        try:
            parsed.network_security = scan_network_security(archive).to_dict()
            for host in parsed.network_security.get("cleartext_domains") or []:
                if host not in parsed.hosts:
                    parsed.hosts.append(host)
        except Exception:
            parsed.network_security = {}
        # Backup rules (fullBackupContent / dataExtractionRules) depth.
        _app_attrs = parsed.manifest.get("application") or {}
        _backup_refs = [
            _str(_app_attrs.get(key))
            for key in ("fullBackupContent", "dataExtractionRules")
            if _str(_app_attrs.get(key))
        ]
        try:
            backup_info = scan_backup_rules(archive, _backup_refs).to_dict()
        except Exception:
            backup_info = {}
        # Sensitive service capability configs (accessibility, device admin...).
        try:
            parsed.service_configs = scan_service_configs(archive, events)
        except Exception:
            parsed.service_configs = []
        # Hybrid framework configuration (Cordova/Capacitor/Flutter/RN).
        try:
            parsed.hybrid_config = scan_hybrid_configs(archive)
        except Exception:
            parsed.hybrid_config = {}
        # Permission protection levels (AOSP map + app-defined later).
        defined_permissions = {
            str(e[2].get("name") or ""): str(e[2].get("protectionLevel") or "")
            for e in events
            if e[0] == "start" and e[1] == "permission"
        }
        _level_names = {"0": "normal", "1": "signature", "2": "privileged", "3": "development"}
        for perm in parsed.permissions:
            level = _level_names.get(
                defined_permissions.get(perm.name, ""), protection_level(perm.name)
            )
            perm.protection = level
        version_match = re.search(r"META-INF/.*\.version", "\n".join(names))
        _ = version_match
        parsed.endpoints, extra_hosts = extract_endpoints(texts)
        parsed.hosts = sorted(
            set(
                [
                    h.lower().strip(".")
                    for h in (parsed.hosts + extra_hosts + parsed.queries_hosts)
                    if h
                ]
            )
            - {""}
        )
        parsed.secrets = scan_secrets(texts, "apk-strings")
        parsed.sdks = detect_sdks("\n".join(texts[:4]), names)
        _fill_sdk_versions(parsed, archive, names)
        parsed.framework = _detect_framework(parsed, names)
        for sdk in parsed.sdks:
            if sdk.name == parsed.framework:
                sdk.category = "framework"
        joined_text = "\n".join(texts)
        indicators: list[str] = []
        for needle in (
            "setJavaScriptEnabled",
            "addJavascriptInterface",
            "setAllowUniversalAccessFromFileURLs",
            "setAllowFileAccessFromFileURLs",
            "setWebContentsDebuggingEnabled",
            "setAllowContentAccess",
            "DES/ECB",
            "AES/ECB",
            "DES/CBC",
            "RC4",
            "ARC4",
            "MessageDigest",
            "MD5",
            "SHA1",
            "java/util/Random",
            "SecureRandom",
            "TrustManager",
            "HostnameVerifier",
            "checkServerTrusted",
            "CertificatePinner",
            "pin-set",
            "Cipher;->getInstance",
            "SecretKeySpec",
        ):
            if needle in joined_text:
                indicators.append(needle)
        parsed.manifest["indicators"] = indicators
        _deep_links(parsed)
        for comp in parsed.components:
            for filt in comp.intent_filters:
                for datum in filt.data:
                    host = (datum.get("host") or "").strip().lower()
                    if host:
                        parsed.hosts.append(host)
        parsed.hosts = sorted(set(parsed.hosts))
        parsed.manifest = {
            "package": parsed.package_name,
            "version_name": _str(parsed.version_name),
            "version_code": parsed.version_code,
            "min_sdk": parsed.min_sdk,
            "target_sdk": parsed.target_sdk,
            "events": len(events),
            "indicators": indicators,
            "defined_permissions": defined_permissions,
            "network_security": parsed.network_security,
            "application": _app_attrs,
            "backup": backup_info,
            "dex_api_usage": parsed.dex_api_usage,
            "service_configs": parsed.service_configs,
            "hybrid": parsed.hybrid_config,
            "has_code": parsed.has_code,
        }
        for event in events:
            if event[0] == "start" and event[1] == "manifest":
                attrs = event[2]
                if "versionCode" in attrs:
                    parsed.version_code = attrs["versionCode"]
                if "versionName" in attrs:
                    parsed.version_name = _str(attrs["versionName"])
                if "installLocation" in attrs:
                    parsed.manifest["installLocation"] = _str(attrs["installLocation"])
            if event[0] == "start" and event[1] == "uses-sdk":
                attrs = event[2]
                if "compileSdkVersion" in attrs:
                    parsed.compile_sdk = attrs["compileSdkVersion"]
        parsed.classes = list(dict.fromkeys(parsed.classes))[:20000]
        parsed.source_files = list(dict.fromkeys(parsed.source_files))[:2000]
        parsed.native_methods = list(dict.fromkeys(parsed.native_methods))[:500]
        # Packer / obfuscation detection over the finalized inventory.
        parsed.packer_info = detect_packer(
            names,
            parsed.classes,
            parsed.native_libraries,
            parsed.dex_api_usage,
            dex_bytes=total_dex_bytes,
            dex_strings=all_dex_strings,
            archive=archive,
        )
        parsed.manifest["packer"] = parsed.packer_info
        return parsed


def _fill_sdk_versions(app: MobileApp, archive: zipfile.ZipFile, names: list[str]) -> None:
    """Fill SDK versions from META-INF *.version / pom.properties."""
    evidence: dict[str, str] = {}
    for name in names:
        upper = name.upper()
        if not upper.startswith("META-INF/"):
            continue
        if not (upper.endswith((".VERSION", ".PROPERTIES"))):
            continue
        try:
            if archive.getinfo(name).file_size > 65536:
                continue
            text = archive.read(name).decode("utf-8", errors="ignore")
        except Exception:
            continue
        vm = re.search(
            r"(?:^|\n)\s*(?:version|implementation[. -]?version)\s*[=:]\s*([0-9][0-9A-Za-z.\-]*)",
            text,
            re.IGNORECASE,
        )
        if not vm:
            vm = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", text)
        if vm:
            evidence[name.lower()] = vm.group(1)
    if not evidence:
        return
    for sdk in app.sdks:
        if sdk.version:
            continue
        key = sdk.name.lower()
        for entry, version in evidence.items():
            stem = Path(entry).name.rsplit(".", 1)[0]
            if key.split("/")[0] in entry or stem in key or key in stem:
                sdk.version = version
                break


def _detect_framework(app: MobileApp, names: list[str]) -> str:
    lowered = [n.lower() for n in names]
    joined = "\n".join(lowered)
    if any(n.endswith(("libflutter.so", "libapp.so")) for n in lowered):
        return "Flutter"
    if "assets/index.android.bundle" in joined or any(
        n.endswith("libreactnativejni.so") for n in lowered
    ):
        return "React Native"
    if any(n == "assets/www/cordova.js" or n.endswith("/cordova.js") for n in lowered):
        return "Cordova"
    if any(n.endswith(".dll") and ("assemblies/" in n) for n in lowered):
        return "Xamarin/Mono"
    if any(n.endswith(("libunity.so", "libil2cpp.so")) for n in lowered):
        return "Unity"
    for sdk in app.sdks:
        if sdk.category == "framework":
            return sdk.name
    return ""


def merge_apps(base: MobileApp, others: list[MobileApp]) -> MobileApp:
    """Merge split APKs into the base app (union semantics)."""
    seen_components = {(c.kind, c.name) for c in base.components}
    seen_perms = {p.name for p in base.permissions}
    for other in others:
        for comp in other.components:
            key = (comp.kind, comp.name)
            if key not in seen_components:
                seen_components.add(key)
                base.components.append(comp)
            else:
                existing = next(c for c in base.components if (c.kind, c.name) == key)
                if comp.exported and not existing.exported:
                    existing.exported = True
                if comp.intent_filters and not existing.intent_filters:
                    existing.intent_filters = comp.intent_filters
        for perm in other.permissions:
            if perm.name not in seen_perms:
                seen_perms.add(perm.name)
                base.permissions.append(perm)
        base.endpoints.extend(other.endpoints)
        base.secrets.extend(other.secrets)
        base.certificates.extend(
            c for c in other.certificates if c.sha256 not in {x.sha256 for x in base.certificates}
        )
        if other.signing_health:
            if not base.signing_health:
                base.signing_health = other.signing_health
            else:
                merged_health = dict(base.signing_health)
                merged_health["schemes"] = sorted(
                    set(base.signing_health.get("schemes") or [])
                    | set(other.signing_health.get("schemes") or [])
                )
                merged_health["issues"] = sorted(
                    set(base.signing_health.get("issues") or [])
                    | set(other.signing_health.get("issues") or [])
                )
                merged_health["has_signing_block"] = bool(
                    base.signing_health.get("has_signing_block")
                    or other.signing_health.get("has_signing_block")
                )
                merged_health["certificates"] = list(
                    base.signing_health.get("certificates") or []
                ) + list(other.signing_health.get("certificates") or [])
                base.signing_health = merged_health
        known_sdks = {s.name for s in base.sdks}
        base.sdks.extend(s for s in other.sdks if s.name not in known_sdks)
        base.hosts = sorted(set(base.hosts) | set(other.hosts))
        base.deep_links = sorted(set(base.deep_links) | set(other.deep_links))
        base.dex_files = sorted(set(base.dex_files) | set(other.dex_files))
        base.native_libraries = sorted(set(base.native_libraries) | set(other.native_libraries))
        base.native_libraries_detail.extend(other.native_libraries_detail)
        base.classes.extend(other.classes)
        base.dex_method_count += other.dex_method_count
        base.native_methods = list(dict.fromkeys(base.native_methods + other.native_methods))
        base.ipc_classes.update(other.ipc_classes)
        base.parse_warnings.extend(other.parse_warnings)
    base.classes = list(dict.fromkeys(base.classes))[:20000]
    base.endpoints = list({e.url: e for e in base.endpoints}.values())[:500]
    base.secrets = list({(s.kind, s.redacted): s for s in base.secrets}.values())[:200]
    if base.signing_health:
        base.manifest["signing_health"] = base.signing_health
    return base


def _inspect_inner_apk(data: bytes, label: str, **kwargs) -> MobileApp:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return _inspect_zip(
            archive, Path(label), hashlib.sha256(data).hexdigest(), len(data), **kwargs
        )


def inspect_aab(path: str | Path, **kwargs) -> MobileApp:
    """Inspect an Android App Bundle (.aab zip container).

    Protovalues manifests (the AAB standard) are only partially
    readable without the proto schema: when AXML parsing yields no
    manifest element, fall back to a package-name string scan and
    still analyze dex/lib/assets/res content.
    """
    aab_path = Path(path)
    if not aab_path.is_file():
        raise FileNotFoundError(str(aab_path))
    buffer = io.BytesIO()
    hint = ""
    with (
        zipfile.ZipFile(aab_path) as src,
        zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as dst,
    ):
        for name in src.namelist():
            if name.startswith("base/manifest/"):
                target = name[len("base/manifest/") :]
            elif name.startswith("base/"):
                target = name[len("base/") :]
            elif name.startswith("META-INF/"):
                target = name
            else:
                continue
            data = src.read(name)
            if target == "AndroidManifest.xml" and not hint:
                decoded = data.decode("utf-8", errors="ignore")
                match = re.search(r"\b([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,})\b", decoded)
                if match:
                    hint = match.group(1)
            dst.writestr(target, data)
    buffer.seek(0)
    with zipfile.ZipFile(buffer) as archive:
        return _inspect_zip(
            archive,
            aab_path,
            _sha256_file(aab_path),
            aab_path.stat().st_size,
            manifest_fallback_hint=hint,
            **kwargs,
        )


def inspect_bundle(path: str | Path, **kwargs) -> MobileApp:
    """Inspect .apks/.xapk bundles (zip of APKs) with split merging."""
    bundle_path = Path(path)
    if not bundle_path.is_file():
        raise FileNotFoundError(str(bundle_path))
    apps: list[MobileApp] = []
    with zipfile.ZipFile(bundle_path) as archive:
        apk_names = [n for n in archive.namelist() if n.lower().endswith(".apk")]
        if not apk_names:
            raise ValueError("no .apk entries in bundle")
        apk_names.sort(key=lambda n: (0 if Path(n).name == "base.apk" else 1, n))
        for name in apk_names:
            try:
                apps.append(
                    _inspect_inner_apk(archive.read(name), f"{bundle_path.name}:{name}", **kwargs)
                )
            except Exception as exc:
                if not apps:
                    raise
                apps[0].parse_warnings.append(f"split skipped {name}: {exc}")
    if len(apps) == 1:
        return apps[0]
    return merge_apps(apps[0], apps[1:])


def inspect_app(path: str | Path, **kwargs) -> MobileApp:
    """Dispatch by suffix: .apk, .aab, .apks/.xapk, .ipa."""
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix == ".apk":
        return inspect_apk(target, **kwargs)
    if suffix == ".aab":
        return inspect_aab(target, **kwargs)
    if suffix in (".apks", ".xapk"):
        return inspect_bundle(target, **kwargs)
    if suffix == ".ipa":
        from .ios import inspect_ipa

        return inspect_ipa(target)
    raise ValueError(f"unsupported mobile artifact: {target}")
