"""Version-over-version diffing for successive builds of one package."""

from __future__ import annotations


def _component_key(comp: dict) -> tuple[str, str]:
    return (str(comp.get("kind") or ""), str(comp.get("name") or ""))


def diff_apps(old: dict, new: dict) -> dict:
    old_comps = {_component_key(c): c for c in (old.get("components") or [])}
    new_comps = {_component_key(c): c for c in (new.get("components") or [])}
    newly_exported = []
    no_longer_exported = []
    for key, comp in new_comps.items():
        prev = old_comps.get(key)
        was = bool(prev.get("exported")) if prev else False
        if comp.get("exported") and not was:
            newly_exported.append({"kind": key[0], "name": key[1]})
    for key, comp in old_comps.items():
        if key not in new_comps and comp.get("exported"):
            no_longer_exported.append({"kind": key[0], "name": key[1]})

    old_perms = {str(p.get("name") or "") for p in (old.get("permissions") or [])}
    new_perms = {str(p.get("name") or "") for p in (new.get("permissions") or [])}
    old_eps = {(e.get("url") or "") for e in (old.get("endpoints") or [])}
    new_eps = {(e.get("url") or "") for e in (new.get("endpoints") or [])}
    old_sdks = {
        str(s.get("name") or ""): str(s.get("version") or "") for s in (old.get("sdks") or [])
    }
    new_sdks = {
        str(s.get("name") or ""): str(s.get("version") or "") for s in (new.get("sdks") or [])
    }
    old_certs = {str(c.get("sha256") or "") for c in (old.get("certificates") or [])}
    new_certs = {str(c.get("sha256") or "") for c in (new.get("certificates") or [])}

    return {
        "from_version": str(old.get("version_name") or old.get("version_code") or ""),
        "to_version": str(new.get("version_name") or new.get("version_code") or ""),
        "from_sha256": str(old.get("sha256") or ""),
        "to_sha256": str(new.get("sha256") or ""),
        "newly_exported_components": newly_exported,
        "no_longer_exported_components": no_longer_exported,
        "permissions_added": sorted(new_perms - old_perms),
        "permissions_removed": sorted(old_perms - new_perms),
        "endpoints_added": sorted(new_eps - old_eps)[:100],
        "endpoints_removed": sorted(old_eps - new_eps)[:100],
        "sdks_added": sorted(set(new_sdks) - set(old_sdks)),
        "sdks_removed": sorted(set(old_sdks) - set(new_sdks)),
        "sdk_version_changes": {
            name: {"from": old_sdks[name], "to": new_sdks[name]}
            for name in set(old_sdks) & set(new_sdks)
            if old_sdks[name] != new_sdks[name]
        },
        "signing_key_changed": bool(old_certs and new_certs and old_certs.isdisjoint(new_certs)),
        "target_sdk_change": [str(old.get("target_sdk") or ""), str(new.get("target_sdk") or "")]
        if str(old.get("target_sdk") or "") != str(new.get("target_sdk") or "")
        else [],
        "has_security_relevant_change": bool(
            newly_exported
            or (old_certs and new_certs and old_certs.isdisjoint(new_certs))
            or len(new_perms - old_perms) > 0
        ),
    }
