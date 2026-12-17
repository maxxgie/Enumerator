"""Plugin system — load custom fingerprints and detection modules via entry points.

Also provides external-result ingest: JSON / JSONL / SARIF finding files
produced by other tools (mobile analyzers, firmware scanners, AD auditors,
semgrep, MobSF, ...) are normalized and imported into Enumerator's DB.
"""

from __future__ import annotations

import hashlib
import json
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, cast

import yaml

from ...verify.fingerprints import Fingerprint, FingerprintDB


def load_fingerprint_plugins(group: str = "subdomain_takeover_plugins") -> list[Fingerprint]:
    """Load Fingerprint lists from installed plugins (entry-point group)."""
    fps: list[Fingerprint] = []
    try:
        eps = entry_points()
        selected = eps.select(group=group) if hasattr(eps, "select") else cast(Any, eps).get(group, [])
    except Exception:
        return fps
    for ep in selected:
        try:
            loaded = ep.load()()
            fps.extend(loaded)
        except Exception:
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


# ------------------------------------------------------- finding ingest --

_SEVERITY_ALIASES = {
    "critical": "critical", "high": "high", "medium": "medium",
    "moderate": "medium", "low": "low", "info": "info",
    "informational": "info", "note": "info", "warning": "medium",
    "error": "high",
}
_SARIF_LEVELS = {"error": "high", "warning": "medium", "note": "info", "none": "info"}


def _norm_severity(value: Any, default: str = "medium") -> str:
    return _SEVERITY_ALIASES.get(str(value or "").strip().lower(), default)


def _normalize_finding(raw: dict, source: str) -> dict:
    return {
        "title": str(raw.get("title") or raw.get("name") or
                     raw.get("ruleId") or "Imported finding")[:300],
        "class": str(raw.get("class") or raw.get("type") or
                     raw.get("ruleId") or "imported")[:120],
        "severity": _norm_severity(raw.get("severity") or raw.get("level")),
        "confidence": str(raw.get("confidence") or "medium")[:40],
        "location": str(raw.get("location") or raw.get("url") or
                        raw.get("file") or raw.get("path") or "")[:500],
        "description": str(raw.get("description") or raw.get("detail") or
                           raw.get("message") or "")[:2000],
        "source": source,
        "raw": raw,
    }


def _from_sarif(doc: dict, source: str) -> list[dict]:
    out: list[dict] = []
    for run in doc.get("runs") or []:
        rules = {}
        for r in (run.get("tool") or {}).get("driver", {}).get("rules") or []:
            rules[r.get("id")] = r
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or "sarif"
            rule = rules.get(rule_id) or {}
            default_cfg = ((rule.get("defaultConfiguration") or {}).get("level")
                           or result.get("level"))
            message = ((result.get("message") or {}).get("text") or "")
            locations = result.get("locations") or []
            loc = ""
            if locations:
                phys = (locations[0].get("physicalLocation") or {})
                art = phys.get("artifactLocation") or {}
                loc = art.get("uri") or ""
                region = phys.get("region") or {}
                if loc and region.get("startLine"):
                    loc = f"{loc}:{region['startLine']}"
            out.append(_normalize_finding({
                "title": (rule.get("shortDescription") or {}).get("text")
                         or rule_id,
                "class": rule_id, "severity": _SARIF_LEVELS.get(
                    str(default_cfg or "").lower(), "medium"),
                "location": loc, "description": message,
            }, source))
    return out


def ingest_findings_file(path: str | Path) -> list[dict]:
    """Load findings from a JSON, JSONL, or SARIF file (normalized).

    Accepted shapes: ``{"findings": [...]}``, a bare list, one finding per
    JSONL line, or a SARIF log. Unknown shapes yield ``[]``.
    """
    p = Path(path)
    source = p.name
    text = p.read_text(encoding="utf-8", errors="replace")
    suffix = p.suffix.lower()
    if suffix == ".sarif" or '"runs"' in text[:2000]:
        try:
            return _from_sarif(json.loads(text), source)
        except json.JSONDecodeError:
            return []
    if suffix == ".jsonl":
        out = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(_normalize_finding(json.loads(line), source))
            except json.JSONDecodeError:
                continue
        return out
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(doc, dict) and isinstance(doc.get("runs"), list):
        return _from_sarif(doc, source)
    items = doc.get("findings") if isinstance(doc, dict) else doc
    if isinstance(items, dict):
        items = items.get("findings") or []
    if not isinstance(items, list):
        return []
    return [_normalize_finding(i, source) for i in items if isinstance(i, dict)]


def import_findings(db: Any, program_id: int, path: str | Path) -> dict:
    """Import normalized findings into ``db`` as evidence + findings."""
    findings = ingest_findings_file(path)
    imported: list[dict] = []
    for f in findings:
        blob = json.dumps(f.get("raw") or f, default=str)
        evidence_id = db.create_evidence(
            program_id, "plugin-ingest",
            f"ingest/{Path(path).name}/{f['class']}.json",
            hashlib.sha256(blob.encode()).hexdigest(), len(blob),
            mime="application/json",
            metadata={"source": f["source"], "class": f["class"]})
        try:
            fid = db.create_finding_from_candidate(program_id, {
                "title": f["title"], "class": f["class"],
                "severity": f["severity"], "confidence": f["confidence"],
                "location": f["location"],
            }, evidence_id=str(evidence_id))
        except TypeError:
            fid = db.create_finding_from_candidate(program_id, {
                "title": f["title"], "class": f["class"],
                "severity": f["severity"], "confidence": f["confidence"],
                "location": f["location"],
            })
        imported.append({"title": f["title"], "finding_id": fid,
                         "severity": f["severity"]})
    return {"imported": imported, "count": len(imported)}