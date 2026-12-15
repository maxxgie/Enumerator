"""Minimal ELF inspection for native libraries in an APK.

Parses the ELF header and section headers to report architecture,
dynamic symbol count, JNI exports (``Java_*`` / ``JNI_OnLoad``), and a
bounded printable-string sample. No execution, no disassembly.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")

_MACHINE = {
    3: "x86",
    62: "x86_64",
    40: "ARM",
    183: "AArch64",
    8: "MIPS",
    20: "PPC",
    243: "RISC-V",
}
_SHT_DYNSYM = 11
_STT_FUNC = 2
_STB_GLOBAL = 1
_STB_WEAK = 2


@dataclass
class NativeLibInfo:
    name: str = ""
    format: str = "elf"
    bits: int = 0
    arch: str = ""
    machine: int = 0
    endian: str = ""
    symbol_count: int = 0
    jni_exports: list[str] = field(default_factory=list)
    exports_sample: list[str] = field(default_factory=list)
    strings_sample: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "format": self.format,
            "bits": self.bits,
            "arch": self.arch,
            "machine": self.machine,
            "symbol_count": self.symbol_count,
            "jni_exports": self.jni_exports,
            "exports_sample": self.exports_sample[:50],
            "strings_sample": self.strings_sample[:100],
        }


def _u16(data: bytes, off: int, en: str) -> int:
    return struct.unpack_from(en + "H", data, off)[0] if off >= 0 and off + 2 <= len(data) else 0


def _u32(data: bytes, off: int, en: str) -> int:
    return struct.unpack_from(en + "I", data, off)[0] if off >= 0 and off + 4 <= len(data) else 0


def _u64(data: bytes, off: int, en: str) -> int:
    return struct.unpack_from(en + "Q", data, off)[0] if off >= 0 and off + 8 <= len(data) else 0


def inspect_native(name: str, data: bytes) -> NativeLibInfo:
    info = NativeLibInfo(name=name)
    if len(data) < 16 or data[:4] != b"\x7fELF":
        info.format = "unknown"
        info.strings_sample = [
            m.group(0).decode("ascii", "ignore") for m in list(_PRINTABLE_RE.finditer(data))[:100]
        ]
        return info
    is64 = data[4] == 2
    en = "<" if data[5] == 1 else ">"
    info.bits = 64 if is64 else 32
    info.endian = en
    info.machine = _u16(data, 18, en)
    info.arch = _MACHINE.get(info.machine, f"machine-{info.machine}")
    try:
        _parse_sections(data, info, is64, en)
    except Exception:
        pass
    info.strings_sample = [
        m.group(0).decode("ascii", "ignore") for m in list(_PRINTABLE_RE.finditer(data))[:200]
    ]
    return info


def _parse_sections(data: bytes, info: NativeLibInfo, is64: bool, en: str) -> None:
    if is64:
        shoff = _u64(data, 0x28, en)
        shentsize = _u16(data, 0x3A, en) or 64
        shnum = _u16(data, 0x3C, en)
        shstrndx = _u16(data, 0x3E, en)
    else:
        shoff = _u32(data, 0x20, en)
        shentsize = _u16(data, 0x2E, en) or 40
        shnum = _u16(data, 0x30, en)
        shstrndx = _u16(data, 0x32, en)
    if shoff == 0 or shnum == 0 or shnum > 4096:
        return

    def shdr(idx: int):
        at = shoff + idx * shentsize
        if is64:
            return {
                "name": _u32(data, at, en),
                "type": _u32(data, at + 4, en),
                "off": _u64(data, at + 24, en),
                "size": _u64(data, at + 32, en),
                "link": _u32(data, at + 40, en),
                "entsize": _u64(data, at + 56, en),
            }
        return {
            "name": _u32(data, at, en),
            "type": _u32(data, at + 4, en),
            "off": _u32(data, at + 16, en),
            "size": _u32(data, at + 20, en),
            "link": _u32(data, at + 24, en),
            "entsize": _u32(data, at + 36, en),
        }

    strtab_hdr = shdr(shstrndx) if shstrndx < shnum else None

    def sec_name(hdr) -> str:
        if not strtab_hdr:
            return ""
        at = int(strtab_hdr["off"]) + int(hdr["name"])
        end = data.find(b"\x00", at)
        return data[at:end].decode("ascii", "ignore") if 0 <= at < end <= len(data) else ""

    for idx in range(shnum):
        hdr = shdr(idx)
        if hdr["type"] != _SHT_DYNSYM:
            continue
        linked = shdr(int(hdr["link"])) if int(hdr["link"]) < shnum else None
        if not linked:
            continue
        str_off = int(linked["off"])
        entsize = int(hdr["entsize"]) or (24 if is64 else 16)
        count = int(hdr["size"]) // entsize if entsize else 0
        info.symbol_count = count
        for s in range(min(count, 200000)):
            at = int(hdr["off"]) + s * entsize
            if is64:
                name_at = _u32(data, at, en)
                st_info = data[at + 4] if at + 4 < len(data) else 0
            else:
                name_at = _u32(data, at, en)
                st_info = data[at + 12] if at + 12 < len(data) else 0
            bind = st_info >> 4
            typ = st_info & 0xF
            if bind not in (_STB_GLOBAL, _STB_WEAK) or typ != _STT_FUNC:
                continue
            soff = str_off + name_at
            end = data.find(b"\x00", soff)
            if not (0 <= soff < end <= len(data)):
                continue
            sname = data[soff:end].decode("ascii", "ignore")
            if sname.startswith("Java_") or sname == "JNI_OnLoad":
                if sname not in info.jni_exports:
                    info.jni_exports.append(sname)
            elif len(info.exports_sample) < 50:
                info.exports_sample.append(sname)
        break
    _ = sec_name  # section names parsed lazily; kept for future use
