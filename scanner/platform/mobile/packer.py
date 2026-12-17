"""Packer / obfuscation detection for Android apps.

Commercial packers (Bangcle, 360 Jiagu, Tencent Legu, DexHelper, ...)
ship recognizable native loader libraries and stub classes, decrypt
the real DEX at runtime, and defeat static analysis. This module
detects those markers plus obfuscation heuristics (dominance of
single-letter class names) so analysis can flag apps whose static
surface cannot be trusted.

Reliability notes:
* Marker matching catches known commercial loaders only; custom/unknown
  packers surface as ``unknown`` entries with anomaly evidence.
* Obfuscation scoring is heuristic and labelled ``indicative``; it is
  never treated as definitive proof of packing.
"""

from __future__ import annotations

import math
import zipfile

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

# Known legitimate-but-suspicious native loader names that often appear
# in packed apps but are not packers by themselves.
_LOADER_HINTS = ("libshell", "libprotect", "libsec", "libguard", "libee", "libjiagu")


def _simple_name(class_desc: str) -> str:
    name = class_desc.strip().lstrip("L").rstrip(";")
    return name.rsplit("/", 1)[-1] if "/" in name else name


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _package_name_entropy(classes: list[str]) -> float:
    """Entropy of the package segments across all class descriptors."""
    segments: list[str] = []
    for c in classes:
        name = c.strip().lstrip("L").rstrip(";")
        if "/" in name:
            pkg = name.rsplit("/", 1)[0]
            segments.extend(pkg.split("/"))
    if not segments:
        return 0.0
    return _shannon_entropy("".join(segments).encode("utf-8", "ignore"))


def _string_density(strings: list[str], dex_bytes: int) -> float:
    """Ratio of printable-string bytes to total DEX bytes (low = packed/encrypted)."""
    if not strings or not dex_bytes:
        return 0.0
    total_chars = sum(len(s) for s in strings)
    return round(total_chars / max(1, dex_bytes), 4)


def detect_packer(
    entry_names: list[str],
    classes: list[str],
    native_libraries: list[str],
    dex_api_usage: dict | None = None,
    dex_bytes: int = 0,
    dex_strings: list[str] | None = None,
    archive: zipfile.ZipFile | None = None,
) -> dict:
    """Detect commercial packers and obfuscation from static markers.

    Returns a dict with ``packers`` (known + unknown entries),
    ``obfuscation`` (heuristic, labelled indicative), ``anomalies`` and
    ``dynamic_loading_refs``.
    """
    haystacks = [n.lower() for n in entry_names]
    haystacks += [n.lower() for n in native_libraries]
    haystacks += [c.lower() for c in classes]
    joined = "\n".join(haystacks)

    packers: list[dict] = []
    anomalies: list[str] = []

    # Known packer markers.
    for packer, markers in PACKER_MARKERS.items():
        for marker in markers:
            if marker in joined:
                packers.append({"packer": packer, "evidence": marker, "certainty": "high"})
                break

    # Unknown-packer anomaly: suspiciously named native libs without a
    # known marker, or many small DEX files.
    for lib in native_libraries:
        low = lib.lower()
        if any(h in low for h in _LOADER_HINTS) and not any(
            p["packer"] for p in packers
        ):
            anomalies.append(f"suspicious-native-lib:{lib}")
            break

    # Multi-DEX with tiny secondary DEX files can indicate a stub.
    if archive is not None:
        dex_files = sorted(n for n in archive.namelist() if n.endswith(".dex"))
        if len(dex_files) > 1:
            small_secondary = 0
            for n in dex_files[1:]:
                try:
                    if archive.getinfo(n).file_size < 4096:
                        small_secondary += 1
                except Exception:
                    pass
            if small_secondary:
                anomalies.append(f"tiny-secondary-dex:{small_secondary}")

    total = len(classes)
    short = sum(1 for c in classes if len(_simple_name(c)) <= 2)
    ratio = (short / total) if total else 0.0
    pkg_entropy = _package_name_entropy(classes)
    dyn = (dex_api_usage or {}).get("dynamic_loading") or {}
    dyn_refs = int(dyn.get("count") or 0) if isinstance(dyn, dict) else 0
    str_density = _string_density(dex_strings or [], dex_bytes)

    # Obfuscation is indicative only: short names + high package entropy +
    # dynamic loading together suggest packing/obfuscation.
    short_names_dominant = total >= 50 and ratio >= 0.8
    high_pkg_entropy = pkg_entropy > 4.0
    obfuscated = bool(
        short_names_dominant
        or (high_pkg_entropy and dyn_refs > 0)
        or (str_density < 0.05 and total >= 100 and dyn_refs > 0)
    )

    return {
        "packers": packers,
        "unknown_packer_indicators": anomalies,
        "obfuscation": {
            "class_count": total,
            "short_name_ratio": round(ratio, 4),
            "package_name_entropy": round(pkg_entropy, 4),
            "string_density": str_density,
            "obfuscated": obfuscated,
            "certainty": "indicative",
        },
        "dynamic_loading_refs": dyn_refs,
    }


def scan_archive_entropy(archive: zipfile.ZipFile, max_files: int = 50) -> dict:
    """Shannon entropy per file entry (high entropy = packed/encrypted)."""
    results: dict[str, float] = {}
    count = 0
    for name in archive.namelist():
        if count >= max_files:
            break
        try:
            info = archive.getinfo(name)
            if info.is_dir():
                continue
            data = archive.read(name)
            results[name] = round(_shannon_entropy(data), 4)
            count += 1
        except Exception:
            continue
    return results
