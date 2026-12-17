"""Mobile exports: CycloneDX SBOM and SARIF for findings."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .models import MobileApp

_SEVERITY_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}

# Optional pluggable CVE / SBOM feed callback.  Signature:
#   vuln_feed(component: dict) -> dict | None
# If provided, to_cyclonedx calls it for each component so external feed
# data (CVEs, advisories, license info) can be merged into the BOM.
VulnFeed = Callable[[dict[str, Any]], dict[str, Any] | None]


def _purl(app: MobileApp, name: str, version: str) -> str:
    safe = (name or "unknown").lower().replace(" ", "-")
    ver = f"@{version}" if version else ""
    return f"pkg:android/{app.package_name or 'unknown'}/{safe}{ver}"


def to_cyclonedx(
    app: MobileApp,
    vuln_feed: VulnFeed | None = None,
) -> dict:
    components: list[dict[str, Any]] = []
    for sdk in app.sdks:
        comp: dict[str, Any] = {
            "type": "library",
            "name": sdk.name,
            "version": sdk.version or "",
            "group": sdk.category or "",
            "purl": _purl(app, sdk.name, sdk.version),
            "evidence": {"identity": [{"field": "purl", "confidence": 0.8}]},
            "source": "sdk-list",
        }
        if vuln_feed is not None:
            try:
                extra = vuln_feed(comp)
                if isinstance(extra, dict):
                    comp.update(extra)
            except Exception:
                pass
        components.append(comp)
    for lib in app.native_libraries_detail:
        comp = {
            "type": "library",
            "name": lib.get("name") or "native-lib",
            "group": "native",
            "purl": _purl(app, lib.get("name") or "", ""),
            "properties": [{"name": "arch", "value": str(lib.get("arch") or "")}],
            "source": "native-libraries",
        }
        if vuln_feed is not None:
            try:
                extra = vuln_feed(comp)
                if isinstance(extra, dict):
                    comp.update(extra)
            except Exception:
                pass
        components.append(comp)
    if app.framework and app.framework not in {s.name for s in app.sdks}:
        comp = {
            "type": "application",
            "name": app.framework,
            "group": "framework",
            "purl": _purl(app, app.framework, ""),
            "source": "framework",
        }
        if vuln_feed is not None:
            try:
                extra = vuln_feed(comp)
                if isinstance(extra, dict):
                    comp.update(extra)
            except Exception:
                pass
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": app.package_name or app.sha256,
                "version": str(app.version_name or app.version_code or ""),
                "hashes": [{"alg": "SHA-256", "content": app.sha256}],
            }
        },
        "components": components,
    }


def to_sarif(app: MobileApp, observations) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for obs in observations:
        if obs.vuln_class not in rules:
            rules[obs.vuln_class] = {
                "id": obs.vuln_class,
                "name": obs.vuln_class,
                "shortDescription": {"text": obs.vuln_class},
                "fullDescription": {"text": f"{obs.vuln_class}: {obs.evidence}"[:500]},
                "properties": {"tags": list(obs.masvs or ())},
            }
        results.append(
            {
                "ruleId": obs.vuln_class,
                "level": _SEVERITY_LEVEL.get(str(obs.severity).lower(), "note"),
                "message": {"text": f"{obs.vuln_class}: {obs.evidence}"[:500]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": obs.location[:300]},
                            "region": {"snippet": {"text": obs.evidence[:300]}},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Enumerator Mobile",
                        "version": "1",
                        "informationUri": "",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "originalUriBaseIds": {"PROJECTROOT": {"uri": "file:///"}},
                "properties": {
                    "package": app.package_name,
                    "sha256": app.sha256,
                    "risk_score": app.risk_score,
                },
            }
        ],
    }
