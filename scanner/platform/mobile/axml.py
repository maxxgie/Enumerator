from __future__ import annotations

import struct
import xml.etree.ElementTree as ET

_UTF8_FLAG = 0x100

_KNOWN_ATTRS = {
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "exported",
    0x0101000B: "enabled",
    0x0101000C: "debuggable",
    0x0101000F: "hasCode",
    0x0101000D: "authorities",
    0x01010016: "grantUriPermissions",
    0x0101001B: "minSdkVersion",
    0x0101001C: "targetSdkVersion",
    0x0101001D: "maxSdkVersion",
    0x0101020C: "versionCode",
    0x0101020D: "versionName",
    0x0101021B: "compileSdkVersion",
    0x01010270: "usesCleartextTraffic",
    0x0101045B: "allowBackup",
    0x01010453: "fullBackupContent",
    0x010104E9: "dataExtractionRules",
    0x010104C7: "extractNativeLibs",
    0x010104FF: "requestLegacyExternalStorage",
    0x01010358: "networkSecurityConfig",
    0x0101001F: "scheme",
    0x01010020: "host",
    0x01010021: "path",
    0x01010022: "pathPrefix",
    0x01010023: "pathPattern",
    0x01010024: "mimeType",
    0x01010027: "minSdkVersion",
    0x0101019C: "testOnly",
}


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0] if off + 2 <= len(data) else 0


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0] if off + 4 <= len(data) else 0


def _read_utf16_len(data: bytes, off: int) -> tuple[int, int]:
    first = _u16(data, off)
    if first & 0x8000:
        return ((first & 0x7FFF) << 16) | _u16(data, off + 2), off + 4
    return first, off + 2


def _read_utf8_len(data: bytes, off: int) -> tuple[int, int]:
    first = data[off] if off < len(data) else 0
    if first & 0x80:
        second = data[off + 1] if off + 1 < len(data) else 0
        return ((first & 0x7F) << 8) | second, off + 2
    return first, off + 1


def _parse_string_pool(data: bytes, chunk_off: int) -> list[str]:
    header_size = _u16(data, chunk_off + 2)
    size = _u32(data, chunk_off + 4)
    string_count = _u32(data, chunk_off + 8)
    flags = _u32(data, chunk_off + 16)
    strings_start = _u32(data, chunk_off + 20)
    offsets_at = chunk_off + header_size
    base = chunk_off + strings_start
    is_utf8 = bool(flags & _UTF8_FLAG)
    strings: list[str] = []
    for idx in range(string_count):
        rel = _u32(data, offsets_at + idx * 4)
        off = base + rel
        if off >= len(data) or off < 0:
            strings.append("")
            continue
        try:
            if is_utf8:
                _, p = _read_utf8_len(data, off)
                byte_len, p = _read_utf8_len(data, p)
                raw = data[p : p + byte_len]
                strings.append(raw.decode("utf-8", errors="replace"))
            else:
                char_len, p = _read_utf16_len(data, off)
                raw = data[p : p + char_len * 2]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except Exception:
            strings.append("")
    return strings[: max(0, min(string_count, size))]


def _typed_value(data_type: int, raw: int, strings: list[str]) -> object:
    if data_type == 0x03:
        return strings[raw] if 0 <= raw < len(strings) else ""
    if data_type == 0x12:
        return bool(raw)
    if data_type == 0x10:
        return raw if raw < 0x80000000 else raw - 0x100000000
    if data_type == 0x11:
        return raw
    if data_type == 0x01:
        return f"@{raw:08x}"
    if data_type == 0x02:
        return f"?{raw:08x}"
    if data_type == 0x04:
        return struct.unpack("<f", struct.pack("<I", raw & 0xFFFFFFFF))[0]
    return raw


def parse_binary_manifest(data: bytes) -> list[tuple] | None:
    if len(data) < 8 or _u16(data, 0) != 0x0003:
        return None
    events: list[tuple] = []
    strings: list[str] = []
    resource_ids: dict[int, int] = {}
    offset = _u16(data, 2) or 8
    total = len(data)
    while offset + 8 <= total:
        chunk_type = _u16(data, offset)
        header_size = _u16(data, offset + 2)
        chunk_size = _u32(data, offset + 4)
        if chunk_size <= 0:
            break
        end = min(total, offset + chunk_size)
        try:
            if chunk_type == 0x0001:
                strings = _parse_string_pool(data, offset)
            elif chunk_type == 0x0180:
                count = (chunk_size - header_size) // 4
                for i in range(max(0, count)):
                    resource_ids[i] = _u32(data, offset + header_size + i * 4)
            elif chunk_type == 0x0102:
                attr_start = _u16(data, offset + 24)
                attr_size = _u16(data, offset + 26)
                attr_count = _u16(data, offset + 28)
                name_idx = _u32(data, offset + 20)
                elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                attrs: dict[str, object] = {}
                attrs_at = offset + 16 + attr_start
                for i in range(attr_count):
                    aoff = attrs_at + i * (attr_size or 20)
                    if aoff + 20 > end + 20:
                        break
                    a_name_idx = _u32(data, aoff + 4)
                    a_raw = _u32(data, aoff + 8)
                    if a_raw == 0xFFFFFFFF:
                        a_raw = -1
                    v_data_type = data[aoff + 15] if aoff + 15 < len(data) else 0
                    v_data = _u32(data, aoff + 16)
                    local = ""
                    if 0 <= a_name_idx < len(strings):
                        local = strings[a_name_idx]
                    rid = resource_ids.get(a_name_idx)
                    if rid in _KNOWN_ATTRS:
                        local = _KNOWN_ATTRS[rid]
                    if not local:
                        continue
                    if isinstance(a_raw, int) and a_raw >= 0:
                        value: object = strings[a_raw] if a_raw < len(strings) else a_raw
                    else:
                        value = _typed_value(v_data_type, v_data, strings)
                    attrs[local] = value
                events.append(("start", elem_name, attrs))
            elif chunk_type == 0x0103:
                name_idx = _u32(data, offset + 20)
                elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
                events.append(("end", elem_name, {}))
            elif chunk_type == 0x0104:
                # ResXMLTree_cdata: string index at +16 (after ResChunk_header
                # and the ResXMLTree_node line/comment fields).
                text_idx = _u32(data, offset + 16)
                if 0 <= text_idx < len(strings) and strings[text_idx]:
                    events.append(("text", strings[text_idx], {}))
        except Exception:
            events.append(("warning", f"chunk@{offset}", {}))
        offset += chunk_size
    return events


def parse_plain_manifest(data: bytes) -> list[tuple] | None:
    try:
        root = ET.fromstring(data.decode("utf-8", errors="strict"))
    except Exception:
        return None
    events: list[tuple] = []

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def walk(el) -> None:
        attrs = {local(k): v for k, v in el.attrib.items()}
        events.append(("start", local(el.tag), attrs))
        if el.text and el.text.strip():
            events.append(("text", el.text.strip(), {}))
        for child in el:
            walk(child)
            if child.tail and child.tail.strip():
                events.append(("text", child.tail.strip(), {}))
        events.append(("end", local(el.tag), {}))

    walk(root)
    return events


def parse_manifest(data: bytes) -> list[tuple]:
    if data.lstrip().startswith(b"<"):
        parsed = parse_plain_manifest(data)
        if parsed is not None:
            return parsed
        return [("warning", "plain-xml-parse-failed", {})]
    parsed_bin = parse_binary_manifest(data)
    if parsed_bin is not None:
        return parsed_bin
    parsed_plain = parse_plain_manifest(data)
    if parsed_plain is not None:
        return parsed_plain
    return [("warning", "manifest-parse-failed", {})]


def _parse_with_androguard(data: bytes) -> list[tuple] | None:
    """Best-effort AXML parsing via androguard AXMLPrinter2.

    Used as an external fallback when the built-in binary parser cannot
    produce usable events. Returns normalized (start/end/text) events or
    None if androguard is unavailable or also fails.
    """
    try:
        from androguard.core.bytecodes.axml import AXMLPrinter  # type: ignore
    except Exception:
        return None
    try:
        axpr = AXMLPrinter(data)
        xml_str = axpr.get_xml()
        if not xml_str:
            return None
        return parse_plain_manifest(xml_str.encode("utf-8"))
    except Exception:
        return None


def parse_coverage(data: bytes) -> dict:
    """Parse a manifest and report coverage/fallback diagnostics.

    Returns a dict with:
      method: "binary" | "plain" | "androguard" | "failed"
      parsed_ok: bool
      events: list[tuple] | None
      warnings: list[str]
      fallback_used: bool
    """
    warnings: list[str] = []
    fallback_used = False

    # 1. Try plain XML first (fast, no structural assumptions).
    if data.lstrip().startswith(b"<"):
        parsed = parse_plain_manifest(data)
        if parsed is not None:
            return {
                "method": "plain",
                "parsed_ok": True,
                "events": parsed,
                "warnings": warnings,
                "fallback_used": False,
            }
        warnings.append("plain-xml-parse-failed")

    # 2. Try built-in binary AXML parser.
    parsed_bin = parse_binary_manifest(data)
    if parsed_bin is not None:
        has_warnings = any(e[0] == "warning" for e in parsed_bin)
        if has_warnings:
            warnings.extend(e[1] for e in parsed_bin if e[0] == "warning")
        return {
            "method": "binary",
            "parsed_ok": not has_warnings,
            "events": parsed_bin,
            "warnings": warnings,
            "fallback_used": fallback_used,
        }

    # 3. External fallback: androguard AXMLPrinter2.
    parsed_ag = _parse_with_androguard(data)
    if parsed_ag is not None:
        fallback_used = True
        return {
            "method": "androguard",
            "parsed_ok": True,
            "events": parsed_ag,
            "warnings": warnings,
            "fallback_used": True,
        }

    warnings.append("manifest-parse-failed")
    return {
        "method": "failed",
        "parsed_ok": False,
        "events": None,
        "warnings": warnings,
        "fallback_used": fallback_used,
    }
