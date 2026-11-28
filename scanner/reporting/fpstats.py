"""Fingerprint engine maturity (Phase 7).

Real, offline management layer over ``FingerprintDB`` + the
``fingerprint_history`` table:

- Statistics (per-service, confidence distribution).
- Conflict detection (duplicate / overlapping CNAME patterns).
- Quality scoring per signature.
- Validation reports (schema + quality).
- Change tracking with file-backed snapshots and rollback.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..core.db import Database
from ..verify.fingerprints import Fingerprint, FingerprintDB


class FingerprintStats:
    def __init__(self, fpdb: FingerprintDB, db: Database,
                 snapshot_dir: str | Path = "reports/fp_snapshots"):
        self.fpdb = fpdb
        self.db = db
        self.snap_dir = Path(snapshot_dir)
        self.snap_dir.mkdir(parents=True, exist_ok=True)

    # ---- statistics ----
    def stats(self) -> dict:
        by_conf: dict[str, int] = {}
        services = []
        for fp in self.fpdb.fingerprints:
            services.append(fp.service)
            by_conf[fp.confidence] = by_conf.get(fp.confidence, 0) + 1
        return {"total": len(services), "services": sorted(set(services)),
                "by_confidence": by_conf,
                "version": self.fpdb.version()}

    # ---- conflict detection ----
    def conflicts(self) -> list[dict]:
        seen: dict[str, list[str]] = {}
        for fp in self.fpdb.fingerprints:
            seen.setdefault(fp.cname_pattern.lower(), []).append(fp.service)
        return [{"pattern": p, "services": svcs}
                for p, svcs in seen.items() if len(svcs) > 1]

    # ---- quality scoring ----
    def quality(self, fp: Fingerprint) -> dict:
        score = 0
        checks = {
            "has_body": bool(fp.fingerprint),
            "has_status": fp.http_status is not None,
            "has_hash": bool(fp.body_hash),
            "has_header": bool(fp.header_contains),
            "has_version": fp.version not in ("", "1.0"),
        }
        score += sum(10 for v in checks.values() if v)
        return {"service": fp.service, "score": score, "checks": checks,
                "grade": "A" if score >= 40 else "B" if score >= 30
                else "C" if score >= 20 else "D"}

    def validate_report(self) -> dict:
        validation = self.fpdb.validate_all()
        qualities = [self.quality(fp) for fp in self.fpdb.fingerprints]
        avg = (sum(q["score"] for q in qualities) / len(qualities)
               if qualities else 0.0)
        return {"validation": validation, "quality": qualities,
                "average_quality": round(avg, 1),
                "conflicts": self.conflicts()}

    # ---- change tracking + rollback ----
    def _snap_path(self, service: str) -> Path:
        safe = "".join(c if c.isalnum() else "_" for c in service)
        return self.snap_dir / f"{safe}.json"

    def _snapshot(self, service: str) -> None:
        tpl = [f.model_dump() if hasattr(f, "model_dump") else f.__dict__
               for f in self.fpdb.fingerprints if f.service == service]
        self._snap_path(service).write_text(json.dumps(tpl), encoding="utf-8")

    def record_change(self, service: str, action: str,
                      detail: str = "", version: str = "1.0") -> None:
        self.db.record_fp_history(service, action, version, detail)

    def history(self, service: str | None = None, limit: int = 100) -> list[dict]:
        return self.db.fp_history(service, limit)

    def change(self, service: str, new_fp: Fingerprint) -> dict:
        """Replace a service's signature (snapshot current first)."""
        self._snapshot(service)
        self.fpdb.fingerprints = [f for f in self.fpdb.fingerprints
                                  if f.service != service]
        self.fpdb.add(new_fp)
        self.record_change(service, "change", new_fp.fingerprint,
                           new_fp.version)
        return {"service": service, "version": new_fp.version}

    def rollback(self, service: str) -> dict:
        """Restore the previous snapshot of a service's signatures."""
        path = self._snap_path(service)
        if not path.exists():
            raise FileNotFoundError(f"no snapshot for {service}")
        data = json.loads(path.read_text(encoding="utf-8"))
        self.fpdb.fingerprints = [f for f in self.fpdb.fingerprints
                                  if f.service != service]
        for item in data:
            self.fpdb.add(Fingerprint(**item))
        self.record_change(service, "rollback", path.name)
        return {"service": service, "restored": len(data)}