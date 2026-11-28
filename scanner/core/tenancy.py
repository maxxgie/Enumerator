"""Complete multi-tenancy (Phase 7).

Strict tenant isolation, per-tenant settings/policies/fingerprint rules,
dashboards, resource quotas, usage statistics, export/import and audit reports.
Backed by the ``tenants`` / ``tenant_usage`` tables + ``User.tenant_id``.
"""

from __future__ import annotations

import json

from .db import Database


class TenantManager:
    def __init__(self, db: Database):
        self.db = db

    # ---- lifecycle ----
    def create(self, name: str, settings: dict | None = None,
               policy: dict | None = None, quotas: dict | None = None) -> int:
        return self.db.upsert_tenant(name, settings, policy, quotas)

    def get(self, name: str) -> dict | None:
        return self.db.get_tenant(name)

    def set_settings(self, name: str, settings: dict) -> None:
        self.db.upsert_tenant(name, settings=settings)

    def set_policy(self, name: str, policy: dict) -> None:
        self.db.upsert_tenant(name, policy=policy)

    def set_quotas(self, name: str, quotas: dict) -> None:
        self.db.upsert_tenant(name, quotas=quotas)

    # ---- policies & fingerprint rules ----
    def policy(self, name: str) -> dict:
        t = self.get(name)
        return (t or {}).get("policy", {})

    def fingerprint_rules(self, name: str) -> list:
        return self.policy(name).get("fingerprints", [])

    def scan_policy(self, name: str) -> dict:
        return self.policy(name).get("scan", {})

    # ---- quotas & usage ----
    def check_quota(self, name: str, metric: str, limit: float) -> bool:
        t = self.get(name)
        if not t:
            return True
        used = self.db.usage(t["id"]).get(metric, 0.0)
        return used < limit

    def record_usage(self, name: str, metric: str, value: float) -> None:
        t = self.get(name)
        if t:
            self.db.record_usage(t["id"], metric, value)

    def usage(self, name: str) -> dict:
        t = self.get(name)
        return self.db.usage(t["id"]) if t else {}

    # ---- dashboard (tenant-scoped) ----
    def dashboard(self, name: str) -> dict:
        t = self.get(name)
        if not t:
            return {}
        return {"tenant": name, "usage": self.db.usage(t["id"]),
                "quotas": t["quotas"], "policy": t["policy"],
                "fingerprint_rules": len(t["policy"].get("fingerprints", []))}

    # ---- export / import ----
    def export(self, name: str) -> dict:
        t = self.get(name)
        if not t:
            raise ValueError("tenant not found")
        return {"name": t["name"], "settings": t["settings"],
                "policy": t["policy"], "quotas": t["quotas"],
                "usage": self.db.usage(t["id"])}

    def import_(self, data: dict) -> int:
        tid = self.db.upsert_tenant(data["name"], data.get("settings"),
                                    data.get("policy"), data.get("quotas"))
        for metric, value in (data.get("usage") or {}).items():
            self.db.record_usage(tid, metric, value)
        return tid

    # ---- audit report ----
    def audit_report(self, name: str) -> dict:
        t = self.get(name)
        if not t:
            return {}
        return {"tenant": name, "usage": self.db.usage(t["id"]),
                "quotas": t["quotas"],
                "within_quotas": all(
                    self.db.usage(t["id"]).get(k, 0.0) < v
                    for k, v in t["quotas"].items())}

    # ---- isolation helper ----
    def visible_user_ids(self, name: str) -> list[int]:
        from sqlalchemy import select
        from .db import User
        t = self.get(name)
        if not t:
            return []
        with self.db.session() as s:
            rows = s.execute(select(User).where(
                User.tenant_id == t["id"])).scalars().all()
            return [u.id for u in rows]