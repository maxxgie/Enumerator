"""iOS .ipa inspection (static, no execution).

Reads the app bundle's Info.plist (binary or XML via ``plistlib``),
extension/appex plists, and the main Mach-O: linked libraries,
minimum OS / SDK versions, encryption (``cryptid``), and stack
executable flag. Results are mapped onto the shared ``MobileApp``
model so the platform pipeline (knowledge, lifecycle, reporting)
treats iOS and Android uniformly.
"""

from __future__ import annotations

import hashlib
import plistlib
import struct
import zipfile
from pathlib import Path

from .models import Component, IntentFilter, MobileApp, Permission

_FAT_MAGIC = 0xCAFEBABE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_MAGIC_32 = 0xFEEDFACE
_LC_REQ_DYLD = 0x80000000
_LC_SEGMENT_64 = 0x19
_LC_SEGMENT = 0x1
_LC_LOAD_DYLIB = 0xC
_LC_LOAD_WEAK_DYLIB = 0x18 | _LC_REQ_DYLD
_LC_RPATH = 0x1C | _LC_REQ_DYLD
_LC_VERSION_MIN_IPHONEOS = 0x25
_LC_BUILD_VERSION = 0x32
_LC_ENCRYPTION_INFO_64 = 0x2C
_LC_ENCRYPTION_INFO = 0x21
_LC_CODE_SIGNATURE = 0x1D
_CSSUPERBLOB_MAGIC = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
_CS_RUNTIME = 0x00010000
_CPU_TYPE_NAMES = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64"}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _load_plist(data: bytes) -> dict:
    try:
        parsed = plistlib.loads(data)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _version_parts(value: object) -> tuple[int, int, int]:
    parts = []
    for chunk in str(value or "").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])  # type: ignore[return-value]


def _decode_version(value: int) -> str:
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def inspect_macho(data: bytes) -> dict:
    """Thin/fat Mach-O summary: archs, minos/sdk, cryptid, dylibs."""
    result: dict = {
        "archs": [],
        "minos": "",
        "sdk": "",
        "cryptid": None,
        "stack_executable": False,
        "dylibs": [],
        "rpaths": [],
        "entitlements": {},
        "hardened_runtime": False,
        "code_signature_flags": 0,
    }
    if len(data) < 8:
        return result
    magic = struct.unpack_from(">I", data, 0)[0]
    slices: list[tuple[int, int]] = []
    if magic == _FAT_MAGIC:
        if len(data) < 8:
            return result
        nfat = struct.unpack_from(">I", data, 4)[0]
        for i in range(min(nfat, 16)):
            at = 8 + i * 20
            if at + 20 > len(data):
                break
            _cputype, cpusub, off, size, _align = struct.unpack_from(">IIIII", data, at)
            slices.append((off, size))
            result["archs"].append(
                _CPU_TYPE_NAMES.get(cpusub if False else _cputype, f"cpu-{_cputype}")
            )
    else:
        slices.append((0, len(data)))
        cputype = struct.unpack_from("<I", data, 4)[0]
        result["archs"].append(_CPU_TYPE_NAMES.get(cputype, f"cpu-{cputype}"))
    for off, _size in slices[:4]:
        _inspect_macho_slice(data, off, result)
    return result


def _inspect_macho_slice(data: bytes, off: int, result: dict) -> None:
    if off + 32 > len(data):
        return
    magic = struct.unpack_from("<I", data, off)[0]
    if magic not in (_MH_MAGIC_64, _MH_MAGIC_32):
        # try big-endian magic bytes
        magic_be = struct.unpack_from(">I", data, off)[0]
        if magic_be not in (_MH_MAGIC_64, _MH_MAGIC_32):
            return
        return  # big-endian slices are not decoded further
    is64 = magic == _MH_MAGIC_64
    ncmds = struct.unpack_from("<I", data, off + 16)[0]
    pos = off + (32 if is64 else 28)
    for _ in range(min(ncmds, 4096)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmdsize < 8 or pos + cmdsize > len(data) + 8:
            break
        try:
            if cmd in (_LC_LOAD_DYLIB, _LC_LOAD_WEAK_DYLIB):
                name_off = struct.unpack_from("<I", data, pos + 8)[0]
                start = pos + name_off
                end = data.find(b"\x00", start, pos + cmdsize)
                if 0 <= start < end <= len(data):
                    result["dylibs"].append(data[start:end].decode("utf-8", "ignore"))
            elif cmd == _LC_RPATH:
                name_off = struct.unpack_from("<I", data, pos + 8)[0]
                start = pos + name_off
                end = data.find(b"\x00", start, pos + cmdsize)
                if 0 <= start < end <= len(data):
                    result["rpaths"].append(data[start:end].decode("utf-8", "ignore"))
            elif (cmd == _LC_VERSION_MIN_IPHONEOS and pos + 16 <= len(data)) or (
                cmd == _LC_BUILD_VERSION and pos + 12 <= len(data)
            ):
                if not result["minos"]:
                    result["minos"] = _decode_version(struct.unpack_from("<I", data, pos + 8)[0])
                    result["sdk"] = _decode_version(struct.unpack_from("<I", data, pos + 12)[0])
            elif cmd in (_LC_ENCRYPTION_INFO_64, _LC_ENCRYPTION_INFO):
                if pos + 16 <= len(data):
                    result["cryptid"] = struct.unpack_from("<I", data, pos + 16)[0]
            elif cmd in (_LC_SEGMENT_64, _LC_SEGMENT):
                flags_at = pos + (72 if cmd == _LC_SEGMENT_64 else 56)
                if flags_at + 4 <= len(data):
                    flags = struct.unpack_from("<I", data, flags_at)[0]
                    if flags & 0x4:  # MH_ALLOW_STACK_EXECUTION
                        result["stack_executable"] = True
            elif cmd == _LC_CODE_SIGNATURE and pos + 16 <= len(data):
                dataoff, datasize = struct.unpack_from("<II", data, pos + 8)
                _parse_code_signature(data, off, dataoff, datasize, result)
        except Exception:
            pass
        pos += cmdsize


def _parse_code_signature(
    data: bytes, slice_off: int, dataoff: int, datasize: int, result: dict
) -> None:
    """Parse the embedded code-signature SuperBlob (entitlements, flags)."""
    base = slice_off + dataoff
    if dataoff <= 0 or datasize < 12 or base + 12 > len(data):
        return
    try:
        magic, _length, count = struct.unpack_from(">III", data, base)
    except Exception:
        return
    if magic != _CSSUPERBLOB_MAGIC or count > 64:
        return
    for i in range(count):
        entry_at = base + 12 + i * 8
        if entry_at + 8 > len(data):
            break
        blob_type, blob_off = struct.unpack_from(">II", data, entry_at)
        blob_at = base + blob_off
        if blob_at + 8 > len(data):
            continue
        blob_magic, blob_len = struct.unpack_from(">II", data, blob_at)
        if blob_len < 8 or blob_at + blob_len > len(data) + 8:
            continue
        blob = data[blob_at : blob_at + blob_len]
        if blob_magic == _CSMAGIC_CODEDIRECTORY and len(blob) >= 16:
            flags = struct.unpack_from(">I", blob, 12)[0]
            result["code_signature_flags"] = flags
            if flags & _CS_RUNTIME:
                result["hardened_runtime"] = True
        elif blob_magic == _CSMAGIC_EMBEDDED_ENTITLEMENTS:
            entitlements = _load_plist(blob[8:])
            for key, value in entitlements.items():
                result["entitlements"].setdefault(key, value)
        elif blob_type == 5:
            # Entitlements slot without the expected magic: try plist anyway.
            entitlements = _load_plist(blob[8:])
            for key, value in entitlements.items():
                result["entitlements"].setdefault(key, value)


def _scan_privacy_manifests(archive: zipfile.ZipFile, names: list[str]) -> dict:
    """Aggregate every PrivacyInfo.xcprivacy in the bundle/frameworks."""
    info: dict = {
        "sources": [],
        "tracking": None,
        "tracking_domains": [],
        "collected_data_types": [],
        "accessed_api_types": [],
    }
    for name in names:
        if not name.lower().endswith("privacyinfo.xcprivacy"):
            continue
        try:
            parsed = _load_plist(archive.read(name))
        except Exception:
            continue
        if not parsed:
            continue
        info["sources"].append(name)
        if isinstance(parsed.get("NSPrivacyTracking"), bool):
            info["tracking"] = bool(parsed.get("NSPrivacyTracking"))
        for domain in parsed.get("NSPrivacyTrackingDomains") or []:
            if str(domain) not in info["tracking_domains"]:
                info["tracking_domains"].append(str(domain))
        for entry in parsed.get("NSPrivacyCollectedDataTypes") or []:
            if isinstance(entry, dict):
                info["collected_data_types"].append(
                    {
                        "data_type": str(entry.get("NSPrivacyCollectedDataType") or ""),
                        "linked": bool(entry.get("NSPrivacyDataTypeLinked")),
                        "tracking": bool(entry.get("NSPrivacyDataTypeTracking")),
                        "purposes": [
                            str(p) for p in (entry.get("NSPrivacyCollectedDataTypePurposes") or [])
                        ],
                    }
                )
        for entry in parsed.get("NSPrivacyAccessedAPITypes") or []:
            if isinstance(entry, dict):
                info["accessed_api_types"].append(
                    {
                        "api_type": str(entry.get("NSPrivacyAccessedAPIType") or ""),
                        "reasons": [
                            str(r) for r in (entry.get("NSPrivacyAccessedAPITypeReasons") or [])
                        ],
                    }
                )
    return info


def _scan_provisioning(archive: zipfile.ZipFile, names: list[str]) -> dict:
    """Extract entitlements from an embedded.mobileprovision (CMS-wrapped plist).

    A .mobileprovision is a PKCS#7 CMS structure whose signed content is an
    XML plist.  We first strip PEM armor (if present), then search for the
    embedded XML plist; plistlib parses it.  No signature verification is
    performed — the provisioning file is treated as opaque carrier data.
    """
    result: dict = {}
    for name in names:
        if not name.lower().endswith(".mobileprovision"):
            continue
        try:
            raw = archive.read(name)
        except Exception:
            continue
        parsed = _parse_provisioning_blob(raw)
        if parsed:
            result = {
                "source": name,
                "entitlements": parsed.get("Entitlements") or {},
                "expiration_date": str(parsed.get("ExpirationDate") or ""),
                "app_id_name": str(parsed.get("AppIDName") or ""),
                "team_id": str(parsed.get("TeamIdentifier") or ""),
                "team_name": str(parsed.get("TeamName") or ""),
                "platform": str(parsed.get("Platform") or ""),
                "provisioning_type": str(parsed.get("ProvisionsAllDevices") or ""),
                "creation_date": str(parsed.get("CreationDate") or ""),
                "time_to_live": str(parsed.get("TimeToLive") or ""),
            }
            break
    return result


def _parse_provisioning_blob(raw: bytes) -> dict:
    """Parse a single .mobileprovision blob into a plist dict.

    Tries, in order:
      1. Strip PEM armor and base64-decode.
      2. Search for embedded XML plist (<?xml ... </plist>).
      3. Try plistlib on the full buffer (plain plist files).
    """
    # 1. Strip PEM armor if present.
    data = raw
    pem_start = raw.find(b"-----BEGIN")
    pem_end = raw.find(b"-----END")
    if pem_start >= 0 and pem_end > pem_start:
        try:
            import base64

            b64_block = raw[pem_start : pem_end + len(b"-----END")]
            lines = [l for l in b64_block.split(b"\n") if not l.startswith(b"-----")]
            data = base64.b64decode(b"".join(lines))
        except Exception:
            data = raw

    # 2. Search for embedded XML plist.
    start = data.find(b"<?xml")
    if start < 0:
        start = data.find(b"<plist")
    end = data.find(b"</plist>", start) if start >= 0 else -1
    if start >= 0:
        chunk = data[start : end + len(b"</plist>")] if end >= 0 else data[start:]
        try:
            parsed = plistlib.loads(chunk)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass

    # 3. Full-buffer plist (plain, non-CMS plist files).
    try:
        parsed = plistlib.loads(data)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    return {}


def inspect_ipa(path: str | Path) -> MobileApp:
    ipa_path = Path(path)
    if not ipa_path.is_file():
        raise FileNotFoundError(str(ipa_path))
    app = MobileApp(
        source_path=str(ipa_path),
        sha256=_sha256_file(ipa_path),
        size_bytes=ipa_path.stat().st_size,
        platform="ios",
    )
    with zipfile.ZipFile(ipa_path) as archive:
        names = archive.namelist()
        app_infos = [n for n in names if n.count("/") == 2 and n.endswith(".app/Info.plist")]
        if not app_infos:
            app_infos = [n for n in names if n.endswith(".app/Info.plist")]
        if not app_infos:
            raise ValueError("no .app/Info.plist; not a valid IPA")
        info_name = min(app_infos)
        bundle_prefix = info_name.rsplit("/", 1)[0] + "/"
        info = _load_plist(archive.read(info_name))
        app.package_name = str(info.get("CFBundleIdentifier") or "")
        app.label = str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "")
        app.version_name = str(info.get("CFBundleShortVersionString") or "")
        app.version_code = str(info.get("CFBundleVersion") or "")
        app.min_sdk = str(info.get("MinimumOSVersion") or "")
        # App Transport Security
        ats = info.get("NSAppTransportSecurity") or {}
        if isinstance(ats, dict):
            if ats.get("NSAllowsArbitraryLoads"):
                app.uses_cleartext_traffic = True
            exceptions = ats.get("NSExceptionDomains") or {}
            if isinstance(exceptions, dict):
                for host in exceptions:
                    if host not in app.hosts:
                        app.hosts.append(host)
        # URL schemes -> deep links / components
        for entry in info.get("CFBundleURLTypes") or []:
            if not isinstance(entry, dict):
                continue
            for scheme in entry.get("CFBundleURLSchemes") or []:
                scheme = str(scheme)
                if not scheme:
                    continue
                app.deep_links.append(f"{scheme}://")
                filt = IntentFilter(data=[{"scheme": scheme}])
                app.components.append(
                    Component(
                        kind="url_scheme",
                        name=scheme,
                        exported=True,
                        exported_explicit=True,
                        intent_filters=[filt],
                        attributes={"role": str(entry.get("CFBundleTypeRole") or "")},
                    )
                )
        # Privacy / usage descriptions present?
        app.manifest["ios"] = {
            "ats_allows_arbitrary_loads": bool(
                isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads")
            ),
            "privacy_descriptions": [
                k
                for k in info
                if isinstance(k, str) and k.startswith("NS") and k.endswith("UsageDescription")
            ],
            "background_modes": list(info.get("UIBackgroundModes") or []),
            "entitlements_hint": "",
        }
        # Extensions (.appex) as components
        for name in names:
            if ".appex/Info.plist" in name:
                try:
                    ext_info = _load_plist(archive.read(name))
                except Exception:
                    continue
                ext_name = name.split(".appex/")[0].rsplit("/", 1)[-1] + ".appex"
                ext_dict = ext_info.get("NSExtension") or {}
                point = (
                    ext_dict.get("NSExtensionPointIdentifier") if isinstance(ext_dict, dict) else ""
                )
                app.components.append(
                    Component(
                        kind="extension",
                        name=ext_name,
                        exported=True,
                        attributes={"point": str(point or "")},
                    )
                )
        # Main executable Mach-O
        executable = str(info.get("CFBundleExecutable") or "")
        macho_name = bundle_prefix + executable if executable else ""
        macho = {}
        if macho_name in names:
            try:
                entry = archive.getinfo(macho_name)
                raw = archive.read(macho_name)[: min(entry.file_size, 64 * 1024 * 1024)]
                macho = inspect_macho(raw)
            except Exception:
                macho = {}
        app.manifest["macho"] = macho
        app.manifest["ios_privacy"] = _scan_privacy_manifests(archive, names)
        app.manifest["ios_provisioning"] = _scan_provisioning(archive, names)
        app.manifest["ios"]["entitlements"] = macho.get("entitlements") or {}
        app.manifest["ios"]["hardened_runtime"] = bool(macho.get("hardened_runtime"))
        if macho.get("minos") and not app.min_sdk:
            app.min_sdk = macho["minos"]
        app.target_sdk = str(macho.get("sdk") or "")
        app.native_libraries = [
            d for d in (macho.get("dylibs") or []) if d.startswith("@executable_path/Frameworks/")
        ]
        app.native_libraries_detail = [
            {
                "name": d,
                "format": "macho",
                "arch": ",".join(macho.get("archs") or []),
            }
            for d in (macho.get("dylibs") or [])
        ]
        app.framework = "iOS"
        app.assets = [n for n in names if n.startswith(bundle_prefix)][:2000]
        app.dex_files = []
        app.hosts = sorted(set(app.hosts))
        app.deep_links = sorted(set(app.deep_links))
        major, _minor, _patch = _version_parts(app.min_sdk)
        app.manifest["indicators"] = []
        if macho.get("cryptid") == 0:
            app.manifest["indicators"].append("unencrypted-binary")
        if macho.get("stack_executable"):
            app.manifest["indicators"].append("stack-executable")
        _ = major
        # Permissions from privacy usage descriptions (iOS equivalent)
        for key in app.manifest["ios"]["privacy_descriptions"]:
            app.permissions.append(Permission(name=f"ios:{key}", protection="ios"))
    return app
