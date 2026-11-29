"""Enterprise reporting platform (Phase 7).

Adds scheduling, templates, branding, permissions, history, approval,
signing and encryption on top of ``Report`` + ``ReportMeta`` (no placeholders):

- Report scheduling (file-backed, persistent).
- Custom report builder via templates (Jinja2 with safe fallback).
- Branding (name / accent / logo path).
- Role-based report permissions.
- Report history + approval workflow (draft→approved→signed).
- HMAC signing and Fernet encryption of generated reports.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path

from ..core.db import Database
from .report import Report


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ReportPlatform:
    PERMISSIONS = {
        "admin": {"*"},
        "operator": {"report:read", "report:write", "report:approve"},
        "viewer": {"report:read"},
    }

    def __init__(self, report: Report, db: Database,
                 secret: str | None = None):
        self.report = report
        self.db = db
        self.secret = (secret or os.environ.get("SCANNER_REPORT_SECRET")
                       or db.get_meta("report_signing_secret"))
        if not self.secret:
            self.secret = secrets.token_urlsafe(32)
            db.set_meta("report_signing_secret", self.secret)
        self.dir = Path(getattr(report, "report_dir", None)
                        or getattr(report, "dir", "reports"))
        self.dir.mkdir(parents=True, exist_ok=True)
        self.sched_path = self.dir / "report_schedule.json"
        self.brand_path = self.dir / "report_brand.json"
        self.templates: dict[str, str] = {
            "summary": "# {{ title }}\n\n{{ body }}\n",
            "finding": "## {{ finding.subdomain }}\n- service: "
                       "{{ finding.service }}\n- severity: "
                       "{{ finding.severity }}\n",
        }

    # ---- scheduling ----
    def schedule(self, name: str, interval_seconds: int,
                 spec: dict | None = None) -> dict:
        data = self._load(self.sched_path)
        data[name] = {"interval_seconds": interval_seconds,
                      "spec": spec or {}, "next_run": _now(),
                      "created_at": _now()}
        self._save(self.sched_path, data)
        return data[name]

    def unschedule(self, name: str) -> None:
        data = self._load(self.sched_path)
        data.pop(name, None)
        self._save(self.sched_path, data)

    def schedules(self) -> dict:
        return self._load(self.sched_path)

    def due_schedules(self) -> list[str]:
        now = datetime.now(timezone.utc)
        due = []
        for name, s in self._load(self.sched_path).items():
            try:
                nxt = datetime.fromisoformat(s["next_run"])
            except Exception:  # noqa: BLE001
                continue
            if now >= nxt:
                due.append(name)
        return due

    # ---- templates / custom builder ----
    def add_template(self, name: str, body: str) -> None:
        self.templates[name] = body

    def render(self, template: str, context: dict) -> str:
        body = self.templates.get(template, template)
        try:
            from jinja2 import Template
            return Template(body).render(**context)
        except Exception:  # noqa: BLE001
            return body.format(**context)

    # ---- branding ----
    def set_branding(self, name: str, accent: str = "#2f81f7",
                     logo: str = "") -> dict:
        brand = {"name": name, "accent": accent, "logo": logo}
        self._save(self.brand_path, brand)
        return brand

    def branding(self) -> dict:
        return self._load(self.brand_path)

    # ---- permissions ----
    def can(self, role: str, permission: str) -> bool:
        grants = self.PERMISSIONS.get(role, set())
        return "*" in grants or permission in grants

    # ---- history / approval ----
    def history(self, limit: int = 100) -> list[dict]:
        return self.db.list_report_meta(limit)

    def approve(self, report_id: int, approver: str) -> None:
        self.db.set_report_status(report_id, "approved", approver)

    # ---- signing / encryption ----
    def _digest(self, report_id: int) -> str:
        from ..core.db import ReportMeta
        with self.db.session() as s:
            r = s.get(ReportMeta, report_id)
            if not r:
                raise ValueError("report not found")
            try:
                content = Path(r.path).read_bytes()
            except OSError:
                content = (r.path + r.fmt).encode("utf-8")
            return hashlib.sha256(r.path.encode("utf-8") + r.fmt.encode("utf-8")
                                  + content).hexdigest()

    def sign(self, report_id: int) -> str:
        from ..core.db import ReportMeta
        with self.db.session() as s:
            r = s.get(ReportMeta, report_id)
            if not r:
                raise ValueError("report not found")
            digest = self._digest(report_id)
            sig = hmac.new(self.secret.encode(), digest.encode(),
                           hashlib.sha256).hexdigest()
            r.signature = sig
            r.signed = True
            r.status = "signed"
            s.commit()
            return sig

    def verify_signature(self, report_id: int) -> bool:
        from ..core.db import ReportMeta
        with self.db.session() as s:
            r = s.get(ReportMeta, report_id)
            if not r or not r.signature:
                return False
            expected = hmac.new(self.secret.encode(),
                                self._digest(report_id).encode(),
                                hashlib.sha256).hexdigest()
            return hmac.compare_digest(r.signature, expected)

    def encrypt(self, report_id: int, key: bytes) -> str:
        from ..platform.secrets import encrypt_file
        from ..core.db import ReportMeta
        with self.db.session() as s:
            r = s.get(ReportMeta, report_id)
            if not r:
                raise ValueError("report not found")
            dst = r.path + ".enc"
            out = encrypt_file(r.path, dst, key)
            r.status = "encrypted"
            s.commit()
            return out

    # ---- helpers ----
    @staticmethod
    def _load(path: Path) -> dict:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    @staticmethod
    def _save(path: Path, data: dict) -> None:
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")