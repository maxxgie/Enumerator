"""Plugin system — load custom fingerprints and detection modules via entry points."""

from __future__ import annotations

from importlib.metadata import entry_points
from pathlib import Path

import yaml

from ..verify.fingerprints import Fingerprint, FingerprintDB


def load_fingerprint_plugins(group: str = "subdomain_takeover_plugins") -> list[Fingerprint]:
    """Load Fingerprint lists from installed plugins (entry-point group)."""
    fps: list[Fingerprint] = []
    try:
        eps = entry_points()
        selected = eps.select(group=group) if hasattr(eps, "select") else eps.get(group, [])
    except Exception:  # noqa: BLE001
        return fps
    for ep in selected:
        try:
            loaded = ep.load()()
            fps.extend(loaded)
        except Exception:  # noqa: BLE001
            continue
    return fps


def load_custom_fingerprints(path: str | Path) -> list[Fingerprint]:
    """Load extra fingerprints from a YAML file (provider templates)."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    out = []
    for raw in data:
        out.append(Fingerprint(
            service=raw["service"], cname_pattern=raw["cname_pattern"],
            fingerprint=raw["fingerprint"], http_status=raw.get("http_status"),
            confidence=raw.get("confidence", "low")))
    return out


def merge(base: FingerprintDB, extra: list[Fingerprint]) -> FingerprintDB:
    return FingerprintDB(base.fingerprints + extra)