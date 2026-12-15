"""Android backup-rules extraction (legacy + Android 12+).

Reads the ``res/xml`` documents referenced by
``android:fullBackupContent`` (pre-Android 12) and
``android:dataExtractionRules`` (Android 12+) and reports which data
domains are included in / excluded from cloud backup and device
transfer, so analysis can tell whether ``allowBackup`` actually
exposes sensitive app data or is properly restricted.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field

from .axml import parse_manifest

_SENSITIVE_DOMAINS = {"sharedpref", "database", "file", "root", "external"}


@dataclass
class BackupRulesInfo:
    sources: list[str] = field(default_factory=list)
    rules: list[dict] = field(default_factory=list)
    included_domains: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)
    sensitive_included: list[str] = field(default_factory=list)
    cloud_backup_rules: bool = False
    device_transfer_rules: bool = False

    def to_dict(self) -> dict:
        return {
            "sources": self.sources,
            "rules": self.rules,
            "included_domains": self.included_domains,
            "excluded_domains": self.excluded_domains,
            "sensitive_included": self.sensitive_included,
            "has_rules": bool(self.sources),
            "cloud_backup_rules": self.cloud_backup_rules,
            "device_transfer_rules": self.device_transfer_rules,
        }


def _resolve_refs(refs: list[str], names: list[str]) -> list[str]:
    lowered = {n.lower(): n for n in names}
    out: list[str] = []
    for ref in refs:
        clean = str(ref or "").strip().lstrip("@")
        if not clean:
            continue
        candidates = [clean, f"res/{clean}"]
        if "/" not in clean:
            candidates += [f"res/xml/{clean}.xml", f"res/xml/{clean}"]
        if not clean.endswith(".xml"):
            candidates.append(f"{clean}.xml")
            candidates.append(f"res/{clean}.xml")
        for cand in candidates:
            hit = lowered.get(cand.lower())
            if hit and hit not in out:
                out.append(hit)
                break
    return out


def scan_backup_rules(
    archive: zipfile.ZipFile,
    refs: list[str],
    max_entries: int = 20,
    max_bytes: int = 2 * 1024 * 1024,
) -> BackupRulesInfo:
    """Parse backup-rule XML resources referenced from the manifest.

    When no explicit references are given, falls back to scanning
    conventional ``res/xml`` backup-rule file names.
    """
    info = BackupRulesInfo()
    names = archive.namelist()
    targets = _resolve_refs(refs, names)
    if not targets:
        for name in names:
            lowered = name.lower()
            if lowered.startswith("res/xml") and any(
                token in lowered
                for token in ("backup", "data_extraction", "extraction_rules")
            ):
                targets.append(name)
    included: set[str] = set()
    excluded: set[str] = set()
    for name in targets[:max_entries]:
        try:
            if archive.getinfo(name).file_size > max_bytes:
                continue
            raw = archive.read(name)
        except Exception:
            continue
        events = parse_manifest(raw)
        if not [
            e
            for e in events
            if len(e) > 1
            and e[1] in ("full-backup-content", "data-extraction-rules")
        ]:
            continue
        info.sources.append(name)
        stack: list[str] = []
        for kind, el, attrs in events:
            if kind == "start":
                stack.append(el)
                if el == "cloud-backup":
                    info.cloud_backup_rules = True
                elif el == "device-transfer":
                    info.device_transfer_rules = True
                elif el in ("include", "exclude"):
                    domain = str(attrs.get("domain") or "").strip().lower()
                    entry = {
                        "action": el,
                        "domain": domain,
                        "path": str(attrs.get("path") or ""),
                        "section": stack[-2] if len(stack) >= 2 else "",
                    }
                    info.rules.append(entry)
                    if domain:
                        (included if el == "include" else excluded).add(domain)
            elif kind == "end":
                for idx in range(len(stack) - 1, -1, -1):
                    if stack[idx] == el:
                        del stack[idx:]
                        break
    info.included_domains = sorted(included)
    info.excluded_domains = sorted(excluded)
    # An explicit include of a sensitive domain only counts as exposed
    # when it is not carved back out by an exclude for the same domain
    # within the same section (cloud-backup vs device-transfer differ).
    by_section: dict[str, tuple[set[str], set[str]]] = {}
    for entry in info.rules:
        inc, exc = by_section.setdefault(entry["section"], (set(), set()))
        if entry["domain"]:
            (inc if entry["action"] == "include" else exc).add(entry["domain"])
    sensitive: set[str] = set()
    for inc, exc in by_section.values():
        sensitive |= {d for d in inc if d in _SENSITIVE_DOMAINS and d not in exc}
    info.sensitive_included = sorted(sensitive)
    return info
