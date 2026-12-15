"""Hybrid framework configuration extraction.

Cordova/Ionic (``config.xml`` whitelists and preferences), Capacitor
(``capacitor.config.json`` server settings), Flutter
(``flutter_assets/AssetManifest``), and React Native bundles carry
security-relevant configuration that plain string scanning misses:
wildcard navigation whitelists, cleartext toggles, and remote code
servers. This module parses those documents from the APK.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
import zipfile

_HERMES_MAGIC = b"\xc6\x1b\x03\x1d"


def _read_capped(archive: zipfile.ZipFile, name: str, cap: int = 4 * 1024 * 1024) -> bytes:
    try:
        if archive.getinfo(name).file_size > cap:
            return archive.read(name)[:cap]
        return archive.read(name)
    except Exception:
        return b""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_cordova(raw: bytes) -> dict:
    info: dict = {"preferences": {}, "access_wildcard": False, "allow_navigation": []}
    try:
        root = ET.fromstring(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return info
    info["widget_id"] = str(root.get("id") or "")
    for el in root.iter():
        name = _local(el.tag)
        if name == "preference":
            key = str(el.get("name") or "")
            if key:
                info["preferences"][key] = str(el.get("value") or "")
        elif name == "access" and str(el.get("origin") or "") == "*":
            info["access_wildcard"] = True
        elif name == "allow-navigation":
            href = str(el.get("href") or "")
            if href:
                info["allow_navigation"].append(href)
    return info


def _parse_capacitor(raw: bytes) -> dict:
    info: dict = {}
    try:
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except Exception:
        return info
    if not isinstance(data, dict):
        return info
    info["app_id"] = str(data.get("appId") or "")
    server = data.get("server") or {}
    if isinstance(server, dict):
        info["server"] = {
            key: server.get(key)
            for key in ("url", "cleartext", "allowNavigation", "androidScheme", "hostname")
            if key in server
        }
    else:
        info["server"] = {}
    return info


def scan_hybrid_configs(archive: zipfile.ZipFile) -> dict:
    """Parse hybrid-framework configuration documents from an APK."""
    names = archive.namelist()
    lowered = {n.lower(): n for n in names}
    result: dict = {}

    # Cordova / Ionic config.xml (usually under assets/www/).
    cordova_name = ""
    for candidate in ("assets/www/config.xml", "config.xml", "assets/config.xml"):
        if candidate in lowered:
            cordova_name = lowered[candidate]
            break
    if not cordova_name:
        for name in names:
            if name.lower().endswith("www/config.xml"):
                cordova_name = name
                break
    if cordova_name:
        parsed = _parse_cordova(_read_capped(archive, cordova_name))
        parsed["source"] = cordova_name
        result["cordova"] = parsed

    # Capacitor generated config.
    for candidate in (
        "assets/capacitor.config.json",
        "assets/www/capacitor.config.json",
        "capacitor.config.json",
    ):
        if candidate in lowered:
            parsed_cap = _parse_capacitor(_read_capped(archive, lowered[candidate]))
            if parsed_cap:
                parsed_cap["source"] = lowered[candidate]
                result["capacitor"] = parsed_cap
            break

    # Flutter assets manifest.
    if "assets/flutter_assets/assetmanifest.json" in lowered:
        raw = _read_capped(archive, lowered["assets/flutter_assets/assetmanifest.json"])
        flutter: dict = {"asset_count": 0}
        try:
            data = json.loads(raw.decode("utf-8", errors="ignore"))
            if isinstance(data, dict):
                flutter["asset_count"] = len(data)
                flutter["assets"] = sorted(str(k) for k in data)[:200]
            elif isinstance(data, list):
                flutter["asset_count"] = len(data)
        except Exception:
            pass
        result["flutter"] = flutter

    # React Native JS/Hermes bundle.
    for bundle in ("assets/index.android.bundle", "assets/index.bundle"):
        if bundle in lowered:
            raw_head = _read_capped(archive, lowered[bundle], cap=64 * 1024)
            result["react_native"] = {
                "bundle": bundle,
                "kind": "hermes" if raw_head.startswith(_HERMES_MAGIC) else "js",
                "size_bytes": archive.getinfo(lowered[bundle]).file_size,
            }
            break

    return result
