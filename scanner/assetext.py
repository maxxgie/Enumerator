"""Advanced asset intelligence (Phase 7).

Layer over the existing ``AssetInventory`` adding lifecycle, discovery history,
change visualization, ownership verification, risk trends, compliance tags,
advanced search and analytics. File-backed under ``reports/asset_intel.json``.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AssetIntelligence:
    LIFECYCLE = ("pending", "active", "retired")

    def __init__(self, report_dir: str | Path = "reports"):
        self.dir = Path(report_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "asset_intel.json"

    def _load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    def _save(self, data: dict) -> None:
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _rec(self, data: dict, host: str) -> dict:
        return data.setdefault(host, {"lifecycle": "active", "history": [],
                                      "compliance": [], "ownership": None,
                                      "risk": []})

    # ---- lifecycle ----
    def set_lifecycle(self, host: str, state: str) -> dict:
        if state not in self.LIFECYCLE:
            raise ValueError(f"lifecycle must be one of {self.LIFECYCLE}")
        data = self._load()
        rec = self._rec(data, host)
        rec["lifecycle"] = state
        rec["history"].append({"ts": _now(), "event": f"lifecycle:{state}"})
        self._save(data)
        return rec

    # ---- discovery history / changes ----
    def record_seen(self, host: str, service: str = "",
                    severity: str = "informational") -> dict:
        data = self._load()
        rec = self._rec(data, host)
        rec["history"].append({"ts": _now(), "event": "seen",
                               "service": service, "severity": severity})
        rec["risk"].append({"ts": _now(), "severity": severity})
        self._save(data)
        return rec

    def history(self, host: str) -> list[dict]:
        return self._rec(self._load(), host)["history"]

    def changes(self, host: str) -> list[dict]:
        return [h for h in self.history(host) if h["event"] != "seen"]

    # ---- ownership verification ----
    def verify_ownership(self, host: str, method: str,
                         verified: bool = True) -> dict:
        data = self._load()
        rec = self._rec(data, host)
        rec["ownership"] = {"method": method, "verified": verified,
                            "ts": _now()}
        self._save(data)
        return rec

    # ---- risk trends ----
    def risk_trends(self, host: str) -> list[dict]:
        return self._rec(self._load(), host)["risk"]

    # ---- compliance tags ----
    def add_compliance(self, host: str, tag: str) -> dict:
        data = self._load()
        rec = self._rec(data, host)
        if tag not in rec["compliance"]:
            rec["compliance"].append(tag)
        self._save(data)
        return rec

    # ---- advanced search ----
    def search(self, query: str = "", lifecycle: str | None = None) -> list[dict]:
        data = self._load()
        out = []
        for host, rec in data.items():
            if query and query.lower() not in host.lower():
                continue
            if lifecycle and rec["lifecycle"] != lifecycle:
                continue
            out.append({"host": host, **rec})
        return out

    # ---- analytics ----
    def analytics(self) -> dict:
        data = self._load()
        by_life: dict[str, int] = {}
        by_service: dict[str, int] = {}
        verified = 0
        for host, rec in data.items():
            by_life[rec["lifecycle"]] = by_life.get(rec["lifecycle"], 0) + 1
            if rec.get("ownership", {}) and rec["ownership"].get("verified"):
                verified += 1
            last = rec["history"][-1] if rec["history"] else {}
            svc = last.get("service", "")
            if svc:
                by_service[svc] = by_service.get(svc, 0) + 1
        return {"total": len(data), "by_lifecycle": by_life,
                "by_service": by_service, "ownership_verified": verified}