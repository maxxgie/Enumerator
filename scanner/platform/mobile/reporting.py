"""Mobile exports: CycloneDX SBOM and SARIF for findings."""

from __future__ import annotations

from typing import Any

from .models import MobileApp

_SEVERITY_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
}


def _purl(app: MobileApp, name: str, version: str) -> str:
    safe = (name or "unknown").lower().replace(" ", "-")
    ver = f"@{version}" if version else ""
    return f"pkg:android/{app.package_name or 'unknown'}/{safe}{ver}"


def to_cyclonedx(app: MobileApp) -> dict:
    components: list[dict[str, Any]] = []
    for sdk in app.sdks:
        components.append(
            {
                "type": "library",
                "name": sdk.name,
                "version": sdk.version or "",
                "group": sdk.category or "",
                "purl": _purl(app, sdk.name, sdk.version),
                "evidence": {"identity": [{"field": "purl", "confidence": 0.8}]},
            }
        )
    for lib in app.native_libraries_detail:
        components.append(
            {
                "type": "library",
                "name": lib.get("name") or "native-lib",
                "group": "native",
                "purl": _purl(app, lib.get("name") or "", ""),
                "properties": [{"name": "arch", "value": str(lib.get("arch") or "")}],
            }
        )
    if app.framework and app.framework not in {s.name for s in app.sdks}:
        components.append(
            {
                "type": "application",
                "name": app.framework,
                "group": "framework",
                "purl": _purl(app, app.framework, ""),
            }
        )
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
