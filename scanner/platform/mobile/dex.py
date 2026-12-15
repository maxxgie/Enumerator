"""Minimal DEX structure parser.

Reads string/type/method id tables and class definitions so mobile
analysis can attribute findings to code: class inventory, superclass
graph (IPC/native surfaces), source files, and native methods.
Bounds-checked throughout; malformed input yields None.
"""

from __future__ import annotations

import struct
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
        }


_ACC_NATIVE = 0x0100


def _decode_mutf8(raw: bytes) -> str:
    # Modified UTF-8: NUL is encoded as 0xC0 0x80; decode leniently.
    try:
        return raw.replace(b"\xc0\x80", b"\x00").decode("utf-8", errors="replace")
    except Exception:
        return ""


def parse_dex(data: bytes, max_strings: int = 200000) -> DexInfo | None:
    if len(data) < 0x70 or data[:3] != b"dex":
        return None
    try:
        return _parse(data, max_strings)
    except Exception:
        return None


def _parse(data: bytes, max_strings: int) -> DexInfo | None:
    info = DexInfo()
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

    strings: list[str] = []
    for i in range(min(string_count, max_strings)):
        at = string_off + i * 4
        if at + 4 > len(data):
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
        if at + 4 > len(data):
            break
        types.append(sget(_u32(data, at)))

    def tget(idx: int) -> str:
        return types[idx] if 0 <= idx < len(types) else ""

    # method names by index for native-method attribution
    method_names: dict[int, str] = {}
    for i in range(min(method_count, 400000)):
        at = method_off + i * 8
        if at + 8 > len(data):
            break
        class_idx = _u16(data, at)
        name_idx = _u32(data, at + 4)
        method_names[i] = f"{tget(class_idx)}->{sget(name_idx)}"

    for i in range(min(class_count, 100000)):
        at = class_off + i * 32
        if at + 32 > len(data):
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
