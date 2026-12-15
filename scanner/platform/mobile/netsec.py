"""Android Network Security Config extraction.

Scans ``res/xml`` resources (binary AXML or plain XML) for
``network-security-config`` documents and reports cleartext
permitted domains, user-added trust anchors, and certificate pins —
per-domain where the config scopes them.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field

from .axml import parse_manifest


@dataclass
class NetworkSecurityInfo:
    cleartext_domains: list[str] = field(default_factory=list)
    cleartext_permitted_global: bool | None = None
    pin_sets: list[dict] = field(default_factory=list)
    user_trust_anchors: bool = False
    custom_trust_anchors: bool = False
    sources: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "cleartext_domains": self.cleartext_domains,
            "cleartext_permitted_global": self.cleartext_permitted_global,
            "pin_sets": self.pin_sets,
            "user_trust_anchors": self.user_trust_anchors,
            "custom_trust_anchors": self.custom_trust_anchors,
            "sources": self.sources,
        }


def _to_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.lower() == "true":
            return True
        if value.lower() == "false":
            return False
    return None


def scan_network_security(
    archive: zipfile.ZipFile, max_entries: int = 200, max_bytes: int = 4 * 1024 * 1024
) -> NetworkSecurityInfo:
    info = NetworkSecurityInfo()
    cleartext_stack: list[bool | None] = []
    current_domains: list[str] = []
    current_pin: dict | None = None
    scanned = 0
    for name in archive.namelist():
        lowered = name.lower()
        if not (lowered.startswith("res/xml") and lowered.endswith(".xml")):
            continue
        if scanned >= max_entries:
            break
        scanned += 1
        try:
            entry = archive.getinfo(name)
            if entry.file_size > max_bytes:
                continue
            raw = archive.read(name)
        except Exception:
            continue
        events = parse_manifest(raw)
        if not any(
            e[0] == "start" and e[1] == "network-security-config" for e in events if len(e) > 1
        ):
            continue
        info.sources.append(name)
        current_domains = []
        element_stack: list[str] = []
        domains_before = len(info.cleartext_domains)
        for kind, el, attrs in events:
            if kind == "text":
                value = str(el).strip()
                if not value:
                    continue
                if element_stack and element_stack[-1] == "domain":
                    host = value.lower()
                    current_domains.append(host)
                    permitted = cleartext_stack[-1] if cleartext_stack else None
                    # Explicit false scopes the domain out of cleartext;
                    # absent attribute keeps the conservative default.
                    if permitted is not False and host not in info.cleartext_domains:
                        info.cleartext_domains.append(host)
                elif element_stack and element_stack[-1] == "pin" and current_pin is not None:
                    current_pin["pins"].append(value)
                continue
            if kind != "start":
                if kind == "end":
                    if el == "pin-set" and current_pin is not None:
                        info.pin_sets.append(current_pin)
                        current_pin = None
                    if el in ("base-config", "domain-config"):
                        if cleartext_stack:
                            cleartext_stack.pop()
                        current_domains = []
                    for idx in range(len(element_stack) - 1, -1, -1):
                        if element_stack[idx] == el:
                            del element_stack[idx:]
                            break
                continue
            element_stack.append(el)
            if el in ("base-config", "domain-config"):
                permitted = _to_bool(attrs.get("cleartextTrafficPermitted"))
                cleartext_stack.append(permitted)
                if el == "base-config" and permitted is not None:
                    info.cleartext_permitted_global = permitted
                current_domains = []
            elif el == "domain":
                # Domain name arrives as the following text event.
                pass
            elif el == "includeSubdomains":
                pass
            elif el == "pin-set":
                current_pin = {
                    "digest": str(attrs.get("digest") or ""),
                    "domains": list(current_domains),
                    "pins": [],
                }
            elif el == "pin" and current_pin is not None:
                # Pin value normally arrives as text; keep any attr value.
                inline = str(attrs.get("value") or "").strip()
                if inline:
                    current_pin["pins"].append(inline)
            elif el == "certificates":
                src = str(attrs.get("src") or "").lower()
                if src == "user":
                    info.user_trust_anchors = True
                elif src == "system":
                    pass
                else:
                    info.custom_trust_anchors = True
        # Fallback for documents whose text events are unavailable:
        # recover domain names with a light decode pass over the raw entry.
        if len(info.cleartext_domains) == domains_before:
            try:
                text = raw.decode("utf-8", errors="ignore")
            except Exception:
                text = ""
            if "<domain" in text:
                import re

                for m in re.finditer(r"<domain[^>]*>([^<]+)</domain>", text):
                    host = m.group(1).strip().lower()
                    if host and host not in info.cleartext_domains:
                        info.cleartext_domains.append(host)
    return info
