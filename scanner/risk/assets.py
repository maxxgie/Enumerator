"""Asset management — file-backed domain/subdomain inventory with history,
classification, criticality, grouping, notes, relationships, and risk ranking."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

CRITICALITY_LEVELS = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
SEVERITY_WEIGHT = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}


class AssetInventory:
    def __init__(self, report_dir: str | Path):
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "assets.json"
        self.data: dict = {"domains": {}, "history": []}
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001
                pass

    def _domain(self, root: str) -> dict:
        return self.data["domains"].setdefault(
            root, {"subdomains": {}, "tags": [], "owner": None, "groups": {}})

    def _entry(self, root: str, host: str) -> dict:
        domain = self._domain(root)
        return domain["subdomains"].setdefault(
            host, {"first_seen": _now(), "criticality": "medium",
                   "groups": [], "notes": [], "related": []})

    def record(self, root: str, results: list[dict]) -> None:
        ts = _now()
        domain = self._domain(root)
        for r in results:
            host = r["subdomain"]
            entry = self._entry(root, host)
            entry["last_seen"] = ts
            entry["cname_chain"] = r.get("cname_chain", [])
            entry["service"] = r.get("matched_service")
            entry["status"] = r.get("status")
            entry["severity"] = (r.get("risk") or {}).get("severity", "informational")
            if r.get("matched_service"):
                entry["provider"] = r["matched_service"]
        self.data["history"].append({"ts": ts, "root": root, "count": len(results)})
        self._save()

    def tag(self, host: str, tag: str) -> None:
        for domain in self.data["domains"].values():
            if host in domain["subdomains"]:
                domain["tags"].append(tag)
                break

    def set_owner(self, root: str, owner: str) -> None:
        if root in self.data["domains"]:
            self.data["domains"][root]["owner"] = owner

    # ---- classification / criticality ----
    def set_criticality(self, root: str, host: str, level: str) -> None:
        if level not in CRITICALITY_LEVELS:
            raise ValueError(f"criticality must be one of {sorted(CRITICALITY_LEVELS)}")
        self._entry(root, host)["criticality"] = level
        self._save()

    def classify(self, root: str, host: str, category: str) -> None:
        entry = self._entry(root, host)
        entry["category"] = category
        self._save()

    # ---- grouping ----
    def add_to_group(self, root: str, host: str, group: str) -> None:
        entry = self._entry(root, host)
        if group not in entry["groups"]:
            entry["groups"].append(group)
        self._domain(root)["groups"].setdefault(group, []).append(host)
        self._save()

    def groups(self, root: str) -> dict:
        return self._domain(root).get("groups", {})

    # ---- notes & relationships ----
    def add_note(self, root: str, host: str, note: str) -> None:
        entry = self._entry(root, host)
        entry["notes"].append({"ts": _now(), "text": note})
        self._save()

    def relate(self, root: str, host: str, other: str) -> None:
        entry = self._entry(root, host)
        if other not in entry["related"]:
            entry["related"].append(other)
        self._save()

    # ---- risk ranking ----
    def risk_rank(self, root: str) -> list[dict]:
        """Return subdomains ranked by severity x criticality (highest first)."""
        domain = self._domain(root)
        ranked = []
        for host, e in domain["subdomains"].items():
            sev = SEVERITY_WEIGHT.get(e.get("severity", "informational"), 1)
            crit = CRITICALITY_LEVELS.get(e.get("criticality", "medium"), 3)
            ranked.append({"host": host, "score": sev * crit,
                           "severity": e.get("severity"),
                           "criticality": e.get("criticality"),
                           "status": e.get("status")})
        ranked.sort(key=lambda x: x["score"], reverse=True)
        return ranked

    def _save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()