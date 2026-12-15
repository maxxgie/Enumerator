"""Sensitive Android service configuration extraction.

Accessibility services, device-admin receivers, notification
listeners, autofill services, input methods, and always-on VPN
services are declared in the manifest but their *capabilities* live
in ``res/xml`` configuration documents (``canRetrieveWindowContent``,
device-admin ``<policies>``, ...). This module resolves those
meta-data references and parses the referenced configurations so
analysis can reason about the actual granted capabilities.
"""

from __future__ import annotations

import zipfile

from .axml import parse_manifest

_COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver", "provider"}

_ACTION_KINDS = {
    "android.accessibilityservice.BIND_ACCESSIBILITY_SERVICE": "accessibility",
    "android.app.action.DEVICE_ADMIN_ENABLED": "device_admin",
    "android.service.notification.NotificationListenerService": "notification_listener",
    "android.service.autofill.AutofillService": "autofill",
    "android.view.InputMethod": "input_method",
    "android.net.VpnService": "vpn",
}

_META_KINDS = {
    "android.accessibilityservice": "accessibility",
    "android.app.device_admin": "device_admin",
    "android.service.notification.listeners": "notification_listener",
    "android.autofill": "autofill",
}


def _resolve_ref(ref: str, names: list[str]) -> str:
    clean = str(ref or "").strip().lstrip("@")
    if not clean:
        return ""
    lowered = {n.lower(): n for n in names}
    candidates = [clean, f"res/{clean}"]
    if "/" not in clean:
        candidates += [f"res/xml/{clean}.xml", f"res/xml/{clean}"]
    if not clean.endswith(".xml"):
        candidates.append(f"{clean}.xml")
        candidates.append(f"res/{clean}.xml")
    for cand in candidates:
        hit = lowered.get(cand.lower())
        if hit:
            return hit
    return ""


def _parse_config(
    archive: zipfile.ZipFile, source: str, max_bytes: int = 2 * 1024 * 1024
) -> dict:
    parsed: dict = {"attributes": {}, "policies": [], "subtypes": 0}
    try:
        if archive.getinfo(source).file_size > max_bytes:
            return parsed
        raw = archive.read(source)
    except Exception:
        return parsed
    for kind, el, attrs in parse_manifest(raw):
        if kind != "start":
            continue
        if el in ("accessibility-service", "autofill-service", "input-method"):
            parsed["attributes"].update({k: str(v) for k, v in attrs.items()})
        elif el == "subtype":
            parsed["subtypes"] += 1
        elif el not in ("device-admin", "uses-policies", "policies") and not attrs:
            # Device-admin policy children (limit-password, wipe-data, ...)
            # are empty elements under <policies>/<uses-policies>.
            parsed["policies"].append(el)
    return parsed


def scan_service_configs(archive: zipfile.ZipFile, events: list[tuple]) -> list[dict]:
    """Extract sensitive-service capability configs from manifest events."""
    names = archive.namelist()
    configs: list[dict] = []
    # stack frames: (tag, component_state_or_None)
    stack: list[tuple[str, dict | None]] = []

    def current_state() -> dict | None:
        for _tag, state in reversed(stack):
            if state is not None:
                return state
        return None

    for kind, el, attrs in events:
        if kind == "start":
            state: dict | None = None
            if el in _COMPONENT_TAGS:
                state = {
                    "component_kind": el,
                    "component": str(attrs.get("name") or ""),
                    "actions": [],
                    "meta": {},
                }
            stack.append((el, state))
            cur = current_state()
            if cur is not None:
                if el == "action":
                    cur["actions"].append(str(attrs.get("name") or ""))
                elif el == "meta-data":
                    cur["meta"][str(attrs.get("name") or "")] = str(
                        attrs.get("resource") or attrs.get("value") or ""
                    )
        elif kind == "end":
            # Finalize component on its end tag.
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx][0] == el:
                    finished = stack[idx][1]
                    del stack[idx:]
                    if finished is not None:
                        _finish_component(archive, names, finished, configs)
                    break
    return configs


def _finish_component(
    archive: zipfile.ZipFile, names: list[str], state: dict, configs: list[dict]
) -> None:
    kind = ""
    for action in state["actions"]:
        if action in _ACTION_KINDS:
            kind = _ACTION_KINDS[action]
            break
    ref = ""
    if not kind:
        for meta_name, meta_ref in state["meta"].items():
            if meta_name in _META_KINDS:
                kind = _META_KINDS[meta_name]
                ref = meta_ref
                break
    else:
        for meta_name, meta_ref in state["meta"].items():
            if _META_KINDS.get(meta_name) == kind:
                ref = meta_ref
                break
    if not kind:
        return
    entry: dict = {
        "component": state["component"],
        "component_kind": state["component_kind"],
        "service_kind": kind,
        "config_source": "",
        "attributes": {},
        "policies": [],
        "subtypes": 0,
    }
    source = _resolve_ref(ref, names) if ref else ""
    if source:
        entry["config_source"] = source
        entry.update(_parse_config(archive, source))
    configs.append(entry)
