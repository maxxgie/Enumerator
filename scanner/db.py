"""Database system — SQLAlchemy 2.0 ORM (production-grade persistence).

Backs the platform entities: domains, subdomains, scans, findings, fingerprints,
users, reports, notifications, orgs/teams/projects/memberships, and the
distributed job queue. Exposes a stable Database facade used across the app.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import (Boolean, Float, ForeignKey, Index, Integer, String, Text,
                        create_engine, func, select)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (DeclarativeBase, Mapped, Session, mapped_column,
                            relationship, sessionmaker)


class Base(DeclarativeBase):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Domain(Base):
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    root: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    owner: Mapped[str | None] = mapped_column(String, nullable=True)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)

    subdomains: Mapped[list["Subdomain"]] = relationship(back_populates="domain")
    scans: Mapped[list["Scan"]] = relationship(back_populates="domain")


class Subdomain(Base):
    __tablename__ = "subdomains"
    __table_args__ = (
        Index("ix_subdomain_host", "domain_id", "host", unique=True),
        Index("ix_subdomain_status", "status"),
        Index("ix_subdomain_severity", "severity"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    host: Mapped[str] = mapped_column(String, nullable=False)
    cname_chain: Mapped[str] = mapped_column(Text, default="[]")
    service: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, default="no_fingerprint_match")
    severity: Mapped[str] = mapped_column(String, default="informational")
    provider: Mapped[str | None] = mapped_column(String, nullable=True)
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)

    domain: Mapped["Domain"] = relationship(back_populates="subdomains")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scan_domain", "domain_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    started_at: Mapped[str] = mapped_column(String)
    finished_at: Mapped[str] = mapped_column(String)
    total: Mapped[int] = mapped_column(Integer, default=0)
    confirmed: Mapped[int] = mapped_column(Integer, default=0)
    manual: Mapped[int] = mapped_column(Integer, default=0)
    elapsed: Mapped[float] = mapped_column(Float, default=0.0)

    domain: Mapped["Domain"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_finding_scan", "scan_id"),
        Index("ix_finding_status", "status"),
        Index("ix_finding_severity", "severity"),
        Index("ix_finding_service", "service"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    subdomain: Mapped[str] = mapped_column(String)
    service: Mapped[str | None] = mapped_column(String, nullable=True)
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String, default="informational")
    confidence: Mapped[str | None] = mapped_column(String, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence: Mapped[str] = mapped_column(Text, default="")
    workflow_status: Mapped[str] = mapped_column(String, default="new")
    assignee: Mapped[str | None] = mapped_column(String, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)

    scan: Mapped["Scan"] = relationship(back_populates="findings")


class FindingComment(Base):
    __tablename__ = "finding_comments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    author: Mapped[str] = mapped_column(String)
    body: Mapped[str] = mapped_column(Text)
    internal: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class FindingEvent(Base):
    __tablename__ = "finding_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    event: Mapped[str] = mapped_column(String)
    detail: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str] = mapped_column(String, default="system")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Fingerprint(Base):
    __tablename__ = "fingerprints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String, unique=True)
    cname_pattern: Mapped[str] = mapped_column(String)
    fingerprint: Mapped[str] = mapped_column(String)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[str] = mapped_column(String, default="low")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (Index("ix_user_api_key", "api_key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String, unique=True)
    email: Mapped[str | None] = mapped_column(String, nullable=True)
    password_hash: Mapped[str | None] = mapped_column(Text, nullable=True)
    role: Mapped[str] = mapped_column(String, default="viewer")
    api_key: Mapped[str | None] = mapped_column(String, nullable=True)
    totp_secret: Mapped[str | None] = mapped_column(String, nullable=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AuthSession(Base):
    __tablename__ = "auth_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    token: Mapped[str] = mapped_column(String, unique=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    expires_at: Mapped[str] = mapped_column(String)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class PasswordReset(Base):
    __tablename__ = "password_resets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    token_hash: Mapped[str] = mapped_column(String)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    expires_at: Mapped[str] = mapped_column(String)
    used: Mapped[bool] = mapped_column(Boolean, default=False)


class Report(Base):
    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(Integer)
    path: Mapped[str] = mapped_column(String)
    format: Mapped[str] = mapped_column(String)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(Integer)
    channel: Mapped[str] = mapped_column(String)
    payload: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Org(Base):
    __tablename__ = "orgs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Team(Base):
    __tablename__ = "teams"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("orgs.id"))
    name: Mapped[str] = mapped_column(String)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("orgs.id"))
    name: Mapped[str] = mapped_column(String)
    root: Mapped[str] = mapped_column(String)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Membership(Base):
    __tablename__ = "memberships"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    team_id: Mapped[int] = mapped_column(ForeignKey("teams.id"))
    username: Mapped[str] = mapped_column(String)
    permission: Mapped[str] = mapped_column(String, default="viewer")


class Job(Base):
    __tablename__ = "jobs"
    __table_args__ = (Index("ix_job_status", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    root: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String, default="queued")  # queued|running|done|failed
    worker: Mapped[str | None] = mapped_column(String, nullable=True)
    result: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class Database:
    """Production facade over SQLAlchemy with a stable public API."""

    def __init__(self, path: str | Path = "scanner.db", echo: bool = False):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        url = self.path if self.path.startswith("sqlite") else f"sqlite:///{self.path}"
        self.engine: Engine = create_engine(url, echo=echo, future=True)
        Base.metadata.create_all(self.engine)
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self.session_factory()

    # ---- connection shim for legacy raw-SQL callers (orgs/tests) ----
    @property
    def conn(self):
        return _ConnShim(self)

    def upsert_domain(self, root: str, owner: str | None = None) -> int:
        with self.session() as s:
            d = s.execute(select(Domain).where(Domain.root == root)).scalar_one_or_none()
            if d:
                return d.id
            d = Domain(root=root, owner=owner, tags="[]", created_at=_now())
            s.add(d)
            s.commit()
            return d.id

    def record_scan(self, domain_id: int, summary: dict, started_at: str) -> int:
        with self.session() as s:
            scan = Scan(domain_id=domain_id, started_at=started_at, finished_at=_now(),
                        total=summary.get("total", 0), confirmed=summary.get("confirmed", 0),
                        manual=summary.get("manual", 0), elapsed=summary.get("elapsed", 0))
            s.add(scan)
            s.commit()
            return scan.id

    def record_finding(self, scan_id: int, f: dict) -> int:
        with self.session() as s:
            finding = Finding(
                scan_id=scan_id, subdomain=f["subdomain"], service=f.get("matched_service"),
                target=f.get("final_target"), status=f["status"],
                severity=(f.get("risk") or {}).get("severity", "informational"),
                confidence=f.get("confidence"), http_status=f.get("http_status"),
                evidence=(f.get("evidence") or "")[:4000])
            s.add(finding)
            s.commit()
            return finding.id

    def upsert_subdomain(self, domain_id: int, r: dict) -> None:
        with self.session() as s:
            sub = s.execute(select(Subdomain).where(
                Subdomain.domain_id == domain_id, Subdomain.host == r["subdomain"]
            )).scalar_one_or_none()
            ts = _now()
            if sub:
                sub.cname_chain = json.dumps(r.get("cname_chain", []))
                sub.service = r.get("matched_service")
                sub.status = r["status"]
                sub.severity = (r.get("risk") or {}).get("severity", "informational")
                sub.provider = r.get("matched_service")
                sub.last_seen = ts
            else:
                s.add(Subdomain(
                    domain_id=domain_id, host=r["subdomain"],
                    cname_chain=json.dumps(r.get("cname_chain", [])),
                    service=r.get("matched_service"), status=r["status"],
                    severity=(r.get("risk") or {}).get("severity", "informational"),
                    provider=r.get("matched_service"), first_seen=ts, last_seen=ts))
            s.commit()

    def add_user(self, username: str, email: str, role: str, api_key: str,
                 password_hash: str | None = None) -> int:
        with self.session() as s:
            u = User(username=username, email=email, role=role, api_key=api_key,
                     password_hash=password_hash, created_at=_now())
            s.add(u)
            s.commit()
            return u.id

    def user_by_key(self, api_key: str):
        with self.session() as s:
            return s.execute(select(User).where(User.api_key == api_key)).scalar_one_or_none()

    def stats(self) -> dict:
        with self.session() as s:
            return {
                "domains": s.execute(select(func.count()).select_from(Domain)).scalar() or 0,
                "subdomains": s.execute(select(func.count()).select_from(Subdomain)).scalar() or 0,
                "scans": s.execute(select(func.count()).select_from(Scan)).scalar() or 0,
                "confirmed": len(s.execute(
                    select(Finding.id).where(Finding.status == "vulnerable")).scalars().all()),
                "users": s.execute(select(func.count()).select_from(User)).scalar() or 0,
            }

    def severity_distribution(self) -> dict:
        with self.session() as s:
            rows = s.execute(select(Finding.severity, func.count()).group_by(Finding.severity)).all()
            return {r[0]: r[1] for r in rows}

    def provider_distribution(self) -> dict:
        with self.session() as s:
            rows = s.execute(select(Finding.service, func.count())
                             .where(Finding.service.is_not(None)).group_by(Finding.service)).all()
            return {r[0]: r[1] for r in rows}

    def list_domains(self, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Domain).order_by(Domain.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": d.id, "root": d.root, "owner": d.owner,
                     "tags": d.tags, "created_at": d.created_at} for d in rows]

    def list_findings(self, limit: int = 100, offset: int = 0,
                      severity: str | None = None, status: str | None = None,
                      service: str | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Finding)
            if severity:
                stmt = stmt.where(Finding.severity == severity)
            if status:
                stmt = stmt.where(Finding.status == status)
            if service:
                stmt = stmt.where(Finding.service == service)
            rows = s.execute(stmt.order_by(Finding.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": f.id, "scan_id": f.scan_id, "subdomain": f.subdomain,
                     "service": f.service, "target": f.target, "status": f.status,
                     "severity": f.severity, "confidence": f.confidence,
                     "http_status": f.http_status, "evidence": f.evidence}
                    for f in rows]

    def get_finding(self, finding_id: int) -> dict | None:
        with self.session() as s:
            f = s.get(Finding, finding_id)
            if not f:
                return None
            return {"id": f.id, "scan_id": f.scan_id, "subdomain": f.subdomain,
                    "service": f.service, "target": f.target, "status": f.status,
                    "severity": f.severity, "confidence": f.confidence,
                    "http_status": f.http_status, "evidence": f.evidence}

    def list_scans(self, limit: int = 100, offset: int = 0,
                   domain_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Scan)
            if domain_id is not None:
                stmt = stmt.where(Scan.domain_id == domain_id)
            rows = s.execute(stmt.order_by(Scan.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": sc.id, "domain_id": sc.domain_id, "started_at": sc.started_at,
                     "total": sc.total, "confirmed": sc.confirmed, "manual": sc.manual,
                     "elapsed": sc.elapsed} for sc in rows]

    def list_subdomains(self, domain_id: int | None = None, limit: int = 100,
                        offset: int = 0) -> list[dict]:
        with self.session() as s:
            stmt = select(Subdomain)
            if domain_id is not None:
                stmt = stmt.where(Subdomain.domain_id == domain_id)
            rows = s.execute(stmt.order_by(Subdomain.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": sd.id, "domain_id": sd.domain_id, "host": sd.host,
                     "service": sd.service, "status": sd.status, "severity": sd.severity,
                     "provider": sd.provider, "first_seen": sd.first_seen,
                     "last_seen": sd.last_seen} for sd in rows]

    def record_report(self, scan_id: int, path: str, fmt: str) -> int:
        with self.session() as s:
            rep = Report(scan_id=scan_id, path=path, format=fmt, created_at=_now())
            s.add(rep)
            s.commit()
            return rep.id

    def list_reports(self, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Report).order_by(Report.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "scan_id": r.scan_id, "path": r.path,
                     "format": r.format, "created_at": r.created_at} for r in rows]

    def list_users(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(User).order_by(User.id)).scalars().all()
            return [{"id": u.id, "username": u.username, "email": u.email,
                     "role": u.role, "totp_enabled": bool(u.totp_secret),
                     "created_at": u.created_at} for u in rows]

    # ---- distributed job queue ----
    def enqueue_job(self, root: str) -> int:
        with self.session() as s:
            j = Job(root=root, status="queued", created_at=_now(), updated_at=_now())
            s.add(j)
            s.commit()
            return j.id

    def claim_job(self, worker: str):
        with self.session() as s:
            j = s.execute(select(Job).where(Job.status == "queued")
                          .order_by(Job.id).limit(1)).scalar_one_or_none()
            if not j:
                return None
            j.status = "running"
            j.worker = worker
            j.updated_at = _now()
            s.commit()
            return {"id": j.id, "root": j.root}

    def finish_job(self, job_id: int, status: str, result: dict) -> None:
        with self.session() as s:
            j = s.get(Job, job_id)
            if j:
                j.status = status
                j.result = json.dumps(result)
                j.updated_at = _now()
                s.commit()

    def backup(self, dest: str | Path) -> str:
        dest = str(dest)
        shutil.copyfile(self.path, dest)
        return dest

    def restore(self, src: str | Path) -> None:
        """Restore the database from a backup file (closes current engine first)."""
        src = str(src)
        if not Path(src).exists():
            raise FileNotFoundError(f"backup not found: {src}")
        self.engine.dispose()
        shutil.copyfile(src, self.path)
        self.engine = create_engine(
            self.path if self.path.startswith("sqlite") else f"sqlite:///{self.path}",
            future=True)
        Base.metadata.create_all(self.engine)
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)

    def health_check(self) -> dict:
        """Run a lightweight self-test and return a health report."""
        checks: dict[str, bool] = {}
        try:
            with self.session() as s:
                s.execute(select(func.count()).select_from(Domain))
            checks["connectivity"] = True
        except Exception:  # noqa: BLE001
            checks["connectivity"] = False
        try:
            with self.session() as s:
                tables = s.execute(select(func.count()).select_from(Subdomain)).scalar() or 0
                findings = s.execute(select(func.count()).select_from(Finding)).scalar() or 0
            checks["schema"] = True
        except Exception:  # noqa: BLE001
            tables = findings = 0
            checks["schema"] = False
        size = Path(self.path).stat().st_size if Path(self.path).exists() else 0
        return {
            "healthy": all(checks.values()),
            "checks": checks,
            "path": self.path,
            "size_bytes": size,
            "subdomains": tables,
            "findings": findings,
        }

    def vacuum(self) -> None:
        """Reclaim unused database space (SQLite VACUUM)."""
        with self.engine.connect() as conn:
            conn.exec_driver_sql("VACUUM")

    def purge_old_scans(self, retention_days: int, keep_subdomains: bool = True) -> dict:
        """Delete scans (and optionally their findings) older than ``retention_days``.

        Returns a summary of what was removed. Subdomains are retained by default so
        the asset inventory history is preserved.
        """
        if retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        cutoff = datetime.fromtimestamp(
            datetime.now(timezone.utc).timestamp() - retention_days * 86400, timezone.utc
        ).isoformat()
        removed = {"scans": 0, "findings": 0}
        with self.session() as s:
            old = s.execute(select(Scan).where(Scan.started_at < cutoff)).scalars().all()
            ids = [sc.id for sc in old]
            if ids:
                from sqlalchemy import delete
                removed["findings"] = len(s.execute(
                    select(Finding.id).where(Finding.scan_id.in_(ids))).scalars().all())
                s.execute(delete(Finding).where(Finding.scan_id.in_(ids)))
                for sc in old:
                    s.delete(sc)
                s.commit()
                removed["scans"] = len(ids)
        return removed

    def get_scan(self, scan_id: int) -> dict | None:
        with self.session() as s:
            sc = s.get(Scan, scan_id)
            if not sc:
                return None
            return {"id": sc.id, "domain_id": sc.domain_id, "started_at": sc.started_at,
                    "finished_at": sc.finished_at, "total": sc.total,
                    "confirmed": sc.confirmed, "manual": sc.manual, "elapsed": sc.elapsed}

    def list_jobs(self, status: str | None = None, limit: int = 100) -> list[dict]:
        with self.session() as s:
            stmt = select(Job)
            if status:
                stmt = stmt.where(Job.status == status)
            rows = s.execute(stmt.order_by(Job.id.desc()).limit(limit)).scalars().all()
            return [{"id": j.id, "root": j.root, "status": j.status, "worker": j.worker,
                     "result": j.result, "created_at": j.created_at,
                     "updated_at": j.updated_at} for j in rows]

    def get_job(self, job_id: int) -> dict | None:
        with self.session() as s:
            j = s.get(Job, job_id)
            if not j:
                return None
            return {"id": j.id, "root": j.root, "status": j.status, "worker": j.worker,
                    "result": j.result, "created_at": j.created_at, "updated_at": j.updated_at}

    def close(self) -> None:
        self.engine.dispose()


class _ConnShim:
    """Minimal raw-SQL compatibility shim over a Session for legacy callers."""

    def __init__(self, db: Database):
        self._db = db
        self._s = db.session()

    def execute(self, stmt, params=None):
        return _ResultShim(self._s.execute(_text(stmt), params or {}))

    def executescript(self, script: str):
        return None

    def commit(self):
        self._s.commit()


class _ResultShim:
    def __init__(self, result):
        self._r = result

    def fetchone(self):
        row = self._r.first()
        return row

    def fetchall(self):
        return self._r.all()

    @property
    def lastrowid(self):
        return getattr(self._r, "lastrowid", 0)


def _text(stmt: str):
    from sqlalchemy import text
    return text(stmt)