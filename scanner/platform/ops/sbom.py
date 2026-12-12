"""SBOM generation & supply-chain auditing (Phase 7).

Offline (no network): generates a CycloneDX 1.4-style SBOM from installed
distributions, audits dependencies, and runs supply-chain checks against
``requirements.txt`` (pinning / hash coverage).
"""

from __future__ import annotations

import json
from importlib import metadata
from pathlib import Path

from ...version import VERSION


class SBOM:
    def __init__(self, component: str = "subdomain-takeover-scanner",
                 version: str = VERSION):
        self.component = component
        self.version = version

    def generate(self, path: str | Path | None = None) -> dict:
        components = []
        for dist in metadata.distributions():
            name = dist.metadata["Name"]
            if not name:
                continue
            components.append({"type": "library", "name": name,
                               "version": dist.version or ""})
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {"component": {"type": "application",
                                       "name": self.component,
                                       "version": self.version}},
            "components": sorted(components, key=lambda c: c["name"].lower()),
        }
        if path:
            Path(path).write_text(json.dumps(sbom, indent=2),
                                  encoding="utf-8")
        return sbom

    def audit(self) -> dict:
        """Offline dependency audit: inventory + pinning coverage."""
        components = self.generate()["components"]
        return {"total_components": len(components),
                "components": components,
                "note": "offline inventory; no vulnerability DB consulted"}

    def supply_chain_checks(self,
                            requirements: str | Path = "requirements.txt") -> dict:
        path = Path(requirements)
        if not path.exists():
            return {"ok": False, "error": "requirements.txt not found"}
        lines = [ln.strip() for ln in
                 path.read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.strip().startswith("#")]
        unpinned = [ln for ln in lines
                    if "==" not in ln and "@" not in ln]
        hashed = [ln for ln in lines if "--hash=" in ln]
        return {
            "ok": not unpinned,
            "total": len(lines),
            "unpinned": unpinned,
            "hashed": len(hashed),
            "recommendation": "pin all deps with == and add --hash for "
                              "supply-chain integrity" if unpinned else "ok",
        }