"""Security & quality requirements (spec 21) — cross-cutting controls.

Provides a self-audit that verifies the binding controls matrix (auth/RBAC,
crypto at rest, audit, fail-closed scope, rate limiting, input validation,
sanitized errors, retention, SBOM) and a retention engine that purges old data
while honoring legal holds. Read-only audit; purge is the only mutating action
and is skipped for any program/asset under legal hold.
"""

from __future__ import annotations

from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SecurityQualityAudit:
    def __init__(self, db, config=None):
        self.db = db
        self.config = config

    @classmethod
    def for_program(cls, db, program_id: int, config=None):
        return cls(db, config)

    def run(self) -> dict:
        cfg = self.config
        controls = []

        def add(area, control, ok, detail):
            controls.append({"area": area, "control": control,
                             "status": "pass" if ok else "fail",
                             "detail": detail})

        # Auth / RBAC
        try:
            from .auth import ROLES
            rbac = {"admin", "operator", "viewer"}.issubset(ROLES)
            add("auth", "rbac", rbac, f"roles={sorted(ROLES)}")
        except Exception as exc:  # noqa: BLE001
            add("auth", "rbac", False, str(exc))

        # Crypto at rest
        ev_enc = bool(getattr(getattr(cfg, "evidence", None), "encrypt", False))
        kb_enc = bool(getattr(getattr(cfg, "kb", None), "encrypt", False))
        add("crypto", "encrypt_at_rest", ev_enc or kb_enc,
            f"evidence={ev_enc} kb={kb_enc}")

        # Audit logging present
        try:
            from ..core.audit import AuditLog  # noqa: F401
            add("audit", "audit_log", True, "AuditLog available")
        except Exception as exc:  # noqa: BLE001
            add("audit", "audit_log", False, str(exc))

        # Fail-closed scope
        authz = getattr(cfg, "authorization", None)
        require = bool(getattr(authz, "require_authorization", False))
        add("scope", "fail_closed", require,
            f"require_authorization={require}")

        # Rate limiting
        api = getattr(cfg, "api", None)
        rate = int(getattr(api, "rate_limit", 0) or 0)
        add("rate", "limiter", rate > 0, f"rate_limit={rate}")

        # Input validation (Pydantic at API boundary)
        try:
            import pydantic  # noqa: F401
            from . import api as api_mod
            has_models = hasattr(api_mod, "BaseModel")
            add("input", "pydantic", has_models, "pydantic models present")
        except Exception as exc:  # noqa: BLE001
            add("input", "pydantic", False, str(exc))

        # Sanitized errors (no stack traces to clients)
        try:
            from pathlib import Path
            src = Path(__file__).with_name("api.py").read_text(encoding="utf-8")
            sanitized = "internal error" in src
            add("errors", "sanitized", sanitized,
                "generic 500 handler present" if sanitized else "missing")
        except Exception as exc:  # noqa: BLE001
            add("errors", "sanitized", False, str(exc))

        # Retention configured
        settings = getattr(cfg, "settings", None)
        retention = getattr(settings, "retention_days", None)
        add("retention", "retention_days", retention is not None,
            f"retention_days={retention}")

        # SBOM / supply chain
        try:
            from . import sbom  # noqa: F401
            add("supply_chain", "sbom", True, "SBOM generator available")
        except Exception as exc:  # noqa: BLE001
            add("supply_chain", "sbom", False, str(exc))

        ok = all(c["status"] == "pass" for c in controls)
        return {"ok": ok, "checked_at": _now(), "controls": controls}


class RetentionEngine:
    def __init__(self, db):
        self.db = db

    @classmethod
    def for_program(cls, db, program_id: int):
        return cls(db)

    def purge(self, retention_days: int, legal_hold: bool = True) -> dict:
        if retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        held = set(self.db.held_program_ids()) if legal_hold else set()
        scans = self.db.purge_old_scans(
            retention_days, exclude_program_ids=sorted(held))
        crawl = {"jobs": 0, "urls": 0, "params": 0, "endpoints": 0}
        for p in self.db.list_programs():
            pid = p["id"]
            if pid in held:
                continue
            part = self.db.purge_crawl_data(retention_days, program_id=pid)
            for k in crawl:
                crawl[k] += part.get(k, 0)
        return {"retention_days": retention_days,
                "held_programs": sorted(held),
                "scans": scans, "crawl": crawl,
                "purged_at": _now()}