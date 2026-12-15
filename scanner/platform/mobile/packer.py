"""Packer / obfuscation detection for Android apps.

Commercial packers (Bangcle, 360 Jiagu, Tencent Legu, DexHelper, ...)
ship recognizable native loader libraries and stub classes, decrypt
the real DEX at runtime, and defeat static analysis. This module
detects those markers plus obfuscation heuristics (dominance of
single-letter class names) so analysis can flag apps whose static
surface cannot be trusted.
"""

from __future__ import annotations

# packer name -> marker substrings (matched case-insensitively against
# zip entry names and DEX class descriptors)
PACKER_MARKERS: dict[str, tuple[str, ...]] = {
    "Bangcle": ("libbangclesec", "com/bangcle", "bangcle"),
    "Qihoo 360 Jiagu": ("libjiagu", "com/qihoo360", "com/stub/stubapp"),
    "Tencent Legu": ("libshella", "libshellx", "com/tencent/legu", "libtup.so"),
    "Baidu Protect": ("libbaiduprotect",),
    "Alibaba Secure": ("libaliprotect", "libsgmain", "libsgsecuritybody"),
    "DexHelper/SecNeo": ("libdexhelper", "com/secneo", "aptkdex"),
    "AppGuard": ("libappguard", "com/appguard"),
    "IJIAMI": ("libexec.so", "libexecmain", "s_h_e_l_l"),
    "NagaLink": ("libnaga",),
}


def _simple_name(class_desc: str) -> str:
    name = class_desc.strip().lstrip("L").rstrip(";")
    return name.rsplit("/", 1)[-1] if "/" in name else name


def detect_packer(
    entry_names: list[str],
    classes: list[str],
    native_libraries: list[str],
    dex_api_usage: dict | None = None,
) -> dict:
    """Detect commercial packers and obfuscation from static markers."""
    haystacks = [n.lower() for n in entry_names]
    haystacks += [n.lower() for n in native_libraries]
    haystacks += [c.lower() for c in classes]
    joined = "\n".join(haystacks)

    packers: list[dict] = []
    for packer, markers in PACKER_MARKERS.items():
        for marker in markers:
            if marker in joined:
                packers.append({"packer": packer, "evidence": marker})
                break

    total = len(classes)
    short = sum(1 for c in classes if len(_simple_name(c)) <= 2)
    ratio = (short / total) if total else 0.0
    obfuscated = total >= 50 and ratio >= 0.8

    dyn = (dex_api_usage or {}).get("dynamic_loading") or {}
    return {
        "packers": packers,
        "obfuscation": {
            "class_count": total,
            "short_name_ratio": round(ratio, 4),
            "obfuscated": obfuscated,
        },
        "dynamic_loading_refs": int(dyn.get("count") or 0) if isinstance(dyn, dict) else 0,
    }
