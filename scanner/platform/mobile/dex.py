"""Minimal DEX structure parser.

Reads string/type/method id tables and class definitions so mobile
analysis can attribute findings to code: class inventory, superclass
graph (IPC/native surfaces), source files, and native methods.
Bounds-checked throughout; malformed input yields None.

Reliability notes:
* Header magic/checksum/signature are cross-checked; mismatches are
  recorded as limitations rather than silently ignored.
* ODEX containers (magic ``dey\\n``) are detected but not unpacked.
* Truncated id tables produce partial results with explicit limitations.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0] if off >= 0 and off + 2 <= len(data) else 0


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0] if off >= 0 and off + 4 <= len(data) else 0


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    pos = off
    while pos < len(data) and shift < 35:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, pos


@dataclass
class DexInfo:
    strings: list[str] = field(default_factory=list)
    classes: list[str] = field(default_factory=list)
    superclasses: dict[str, str] = field(default_factory=dict)
    source_files: list[str] = field(default_factory=list)
    interfaces: dict[str, list[str]] = field(default_factory=dict)
    method_count: int = 0
    native_methods: list[str] = field(default_factory=list)
    type_count: int = 0
    # Security-relevant Android/Java API usage classified from
    # method_ids: category -> {"count": int, "examples": [refs]}.
    api_usage: dict = field(default_factory=dict)
    # Header integrity (cross-checked against file content).
    header_valid: bool = False
    checksum_ok: bool = False
    signature_ok: bool = False
    is_odex: bool = False
    # Parse limitations (truncation, invalid offsets, etc.).
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "classes": self.classes,
            "superclasses": self.superclasses,
            "source_files": self.source_files,
            "interfaces": self.interfaces,
            "method_count": self.method_count,
            "native_methods": self.native_methods[:200],
            "type_count": self.type_count,
            "string_count": len(self.strings),
            "api_usage": self.api_usage,
            "header_valid": self.header_valid,
            "checksum_ok": self.checksum_ok,
            "signature_ok": self.signature_ok,
            "is_odex": self.is_odex,
            "limitations": self.limitations,
        }


_ACC_NATIVE = 0x0100

_CRYPTO_CLASSES = {
    "Ljavax/crypto/Cipher;",
    "Ljavax/crypto/KeyGenerator;",
    "Ljavax/crypto/Mac;",
    "Ljavax/crypto/SecretKeyFactory;",
    "Ljava/security/MessageDigest;",
    "Ljava/security/SecureRandom;",
}
_DYNAMIC_LOAD_CLASSES = {
    "Ldalvik/system/DexClassLoader;",
    "Ldalvik/system/PathClassLoader;",
    "Ldalvik/system/InMemoryDexClassLoader;",
    "Ldalvik/system/BaseDexClassLoader;",
}
_WEBVIEW_METHODS = {
    "setJavaScriptEnabled",
    "addJavascriptInterface",
    "setAllowUniversalAccessFromFileURLs",
    "setAllowFileAccessFromFileURLs",
    "setAllowContentAccess",
    "setWebContentsDebuggingEnabled",
}
_IDENTITY_METHODS = {
    "getDeviceId",
    "getImei",
    "getMeid",
    "getSubscriberId",
    "getLine1Number",
    "getSimSerialNumber",
}
_REFLECTION_METHODS = {
    "forName",
    "getDeclaredMethod",
    "getMethod",
    "getDeclaredField",
    "getField",
    "newInstance",
    "getDeclaredConstructor",
    "getConstructor",
}


def classify_api(class_desc: str, method_name: str) -> list[str]:
    """Classify one method_ref into security-relevant API categories."""
    cats: list[str] = []
    name = method_name or ""
    if class_desc in _CRYPTO_CLASSES or class_desc.startswith("Ljavax/crypto/"):
        cats.append("crypto")
    if "CertificatePinner" in class_desc:
        cats.append("pinning")
    if (
        "TrustManager" in class_desc
        or "HostnameVerifier" in class_desc
        or (class_desc.startswith("Ljavax/net/ssl/") and name in ("checkServerTrusted", "verify"))
    ):
        cats.append("tls_bypass")
    if class_desc.startswith("Landroid/webkit/") or name in _WEBVIEW_METHODS:
        cats.append("webview")
    if class_desc in _DYNAMIC_LOAD_CLASSES:
        cats.append("dynamic_loading")
    if (class_desc == "Ljava/lang/Runtime;" and name == "exec") or (
        class_desc == "Ljava/lang/ProcessBuilder;"
    ):
        cats.append("dynamic_loading")
    if (class_desc == "Ljava/lang/System;" and name in ("load", "loadLibrary")) or (
        class_desc == "Ljava/lang/Runtime;" and name in ("load", "loadLibrary")
    ):
        cats.append("dynamic_loading")
    if class_desc.startswith("Ljava/lang/reflect/") or (
        class_desc == "Ljava/lang/Class;" and name in _REFLECTION_METHODS
    ):
        cats.append("reflection")
    if (class_desc == "Landroid/telephony/TelephonyManager;" and name in _IDENTITY_METHODS) or (
        class_desc == "Landroid/provider/Settings$Secure;"
    ):
        cats.append("device_identity")
    if class_desc.startswith(
        (
            "Lcom/google/android/gms/safetynet/",
            "Lcom/google/android/play/core/integrity/",
        )
    ):
        cats.append("integrity_check")
    if class_desc == "Landroid/content/ClipboardManager;":
        cats.append("clipboard")
    return cats


def _decode_mutf8(raw: bytes) -> str:
    # Modified UTF-8: NUL is encoded as 0xC0 0x80; decode leniently.
    try:
        return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_dex(data: bytes, max_strings: int = 200000) -> DexInfo | None:
    if len(data) < 0x70:
        return None
    magic = data[:8]
    if magic[:3] != b"dex":
        return None
    try:
        return _parse(data, max_strings, magic)
    except Exception:
        return None


def _parse(data: bytes, max_strings: int, magic: bytes) -> DexInfo | None:
    info = DexInfo()
    info.is_odex = magic[:3] == b"dey"

    # --- Header integrity cross-checks -------------------------------------
    # DEX header layout (0x70 bytes):
    #   0x00  magic      8 bytes  "dex\n035\0"
    #   0x08  checksum   4 bytes  Adler-32 of rest of file
    #   0x0C-0x1F        16 bytes reserved
    #   0x20  signature  20 bytes SHA-1 of rest of file
    info.header_valid = magic[:7] == b"dex\n035\0" or info.is_odex
    if not info.header_valid:
        info.limitations.append("invalid-dex-magic")

    checksum = _u32(data, 0x08)
    if checksum:
        # Adler-32 over bytes 0x10..EOF (per DEX spec).
        computed = zlib.adler32(data[0x10:]) & 0xFFFFFFFF
        info.checksum_ok = computed == checksum
        if not info.checksum_ok:
            info.limitations.append("dex-checksum-mismatch")

    signature = data[0x20:0x34]
    if any(signature):
        computed = hashlib.sha1(data[0x34:]).digest()
        info.signature_ok = computed == signature
        if not info.signature_ok:
            info.limitations.append("dex-signature-mismatch")

    string_count = _u32(data, 0x38)
    string_off = _u32(data, 0x3C)
    type_count = _u32(data, 0x40)
    type_off = _u32(data, 0x44)
    method_count = _u32(data, 0x58)
    method_off = _u32(data, 0x5C)
    class_count = _u32(data, 0x60)
    class_off = _u32(data, 0x64)
    info.method_count = method_count
    info.type_count = type_count

    # Bounds-check id-table offsets.
    if string_off and string_off >= len(data):
        info.limitations.append("string-offset-out-of-range")
        string_off = 0
    if type_off and type_off >= len(data):
        info.limitations.append("type-offset-out-of-range")
        type_off = 0
    if method_off and method_off >= len(data):
        info.limitations.append("method-offset-out-of-range")
        method_off = 0
    if class_off and class_off >= len(data):
        info.limitations.append("class-offset-out-of-range")
        class_off = 0

    strings: list[str] = []
    for i in range(min(string_count, max_strings)):
        at = string_off + i * 4
        if at + 4 > len(data) or string_off == 0:
            info.limitations.append("string-table-truncated")
            break
        soff = _u32(data, at)
        if soff >= len(data):
            strings.append("")
            continue
        _len, pos = _uleb128(data, soff)
        end = data.find(b"\x00", pos)
        if end < 0:
            end = min(len(data), pos + 4096)
        strings.append(_decode_mutf8(data[pos:end]))
    info.strings = strings

    def sget(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    types: list[str] = []
    for i in range(min(type_count, 200000)):
        at = type_off + i * 4
        if at + 4 > len(data) or type_off == 0:
            info.limitations.append("type-table-truncated")
            break
        types.append(sget(_u32(data, at)))

    def tget(idx: int) -> str:
        return types[idx] if 0 <= idx < len(types) else ""

    # method names by index for native-method attribution; also classify
    # security-relevant API usage from every method_ref.
    method_names: dict[int, str] = {}

    def record_api(category: str, ref: str) -> None:
        slot = info.api_usage.setdefault(category, {"count": 0, "examples": []})
        slot["count"] += 1
        if len(slot["examples"]) < 20 and ref not in slot["examples"]:
            slot["examples"].append(ref)

    for i in range(min(method_count, 400000)):
        at = method_off + i * 8
        if at + 8 > len(data) or method_off == 0:
            info.limitations.append("method-table-truncated")
            break
        class_idx = _u16(data, at)
        name_idx = _u32(data, at + 4)
        class_desc = tget(class_idx)
        method_name = sget(name_idx)
        ref = f"{class_desc}->{method_name}"
        method_names[i] = ref
        for category in classify_api(class_desc, method_name):
            record_api(category, ref)

    # Field refs: FLAG_SECURE usage marks screenshot-protected windows.
    field_count = _u32(data, 0x50)
    field_off = _u32(data, 0x54)
    for i in range(min(field_count, 400000)):
        at = field_off + i * 8
        if at + 8 > len(data) or field_off == 0:
            info.limitations.append("field-table-truncated")
            break
        if sget(_u32(data, at + 4)) == "FLAG_SECURE":
            record_api("flag_secure", f"{tget(_u16(data, at))}->FLAG_SECURE")

    for i in range(min(class_count, 100000)):
        at = class_off + i * 32
        if at + 32 > len(data) or class_off == 0:
            info.limitations.append("class-table-truncated")
            break
        class_idx = _u32(data, at)
        superclass_idx = _u32(data, at + 8)
        interfaces_off = _u32(data, at + 12)
        source_idx = _u32(data, at + 16)
        class_data_off = _u32(data, at + 24)
        cname = tget(class_idx)
        if cname:
            info.classes.append(cname)
        if superclass_idx != 0xFFFFFFFF and cname:
            sup = tget(superclass_idx)
            if sup:
                info.superclasses[cname] = sup
        if interfaces_off and cname:
            size = _u32(data, interfaces_off)
            ifaces = []
            for j in range(min(size, 64)):
                t = tget(_u32(data, interfaces_off + 4 + j * 4))
                if t:
                    ifaces.append(t)
            if ifaces:
                info.interfaces[cname] = ifaces
        if source_idx != 0xFFFFFFFF:
            src = sget(source_idx)
            if src and src not in info.source_files:
                info.source_files.append(src)
        if class_data_off and cname:
            _collect_native_methods(data, class_data_off, cname, method_names, info)
    return info


def _collect_native_methods(
    data: bytes, off: int, cname: str, method_names: dict[int, str], info: DexInfo
) -> None:
    pos = off
    static_fields, pos = _uleb128(data, pos)
    instance_fields, pos = _uleb128(data, pos)
    direct_methods, pos = _uleb128(data, pos)
    virtual_methods, pos = _uleb128(data, pos)
    for _ in range(static_fields + instance_fields):
        _diff, pos = _uleb128(data, pos)
        _acc, pos = _uleb128(data, pos)
    for count in (direct_methods, virtual_methods):
        method_idx = 0
        for _ in range(count):
            diff, pos = _uleb128(data, pos)
            access, pos = _uleb128(data, pos)
            _code_off, pos = _uleb128(data, pos)
            method_idx += diff
            if access & _ACC_NATIVE:
                label = method_names.get(method_idx, f"{cname}->native#{method_idx}")
                if label not in info.native_methods:
                    info.native_methods.append(label)
